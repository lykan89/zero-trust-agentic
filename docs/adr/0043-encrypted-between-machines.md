# ADR 0043: What crosses the network between two machines is encrypted

Status: accepted (2026-12-26)

## Context

Finding 25 of the outside audit: no TLS between the services or to the mail server. Three connections could be listened
to by somebody inside the network:

- **From the load balancer to the pods.** The browser spoke HTTPS up to the load balancer, and from there plain HTTP. The
  passwords typed on Keycloak's sign-in page, the session cookies and the answers crossed the network once more in clear.
  AWS encrypts the traffic between some instance types by itself. Ours (t4g) is not one of them, and traffic through a
  load balancer is left out in any case
  ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/data-protection.html#encryption-transit)).
- **To the mail server.** The login from Vault and every approved email went out in clear. In our setup the server is
  Mailpit, a stand-in in the same cluster. With a real one, on the internet, anyone on the way could have read both.
- **Between pods on different machines.** The cluster has one machine, so today nothing leaves it. While AWS replaces a
  machine there are two, and a second one is a number in a file.

## Decision

- **HTTPS from the load balancer up to the pod.** The chat page, the approval page and Keycloak each have a key and a
  self-signed certificate of their own, made by Terraform for the session. The load balancer reaches Keycloak on 8443; its
  port 8080 is for the other pods only.
- **A mail server on another machine gets nothing before the connection is encrypted** and its certificate is checked:
  the right name, and signed by somebody we trust (`SMTP_CA_FILE`, or the public authorities). `SMTP_TLS` picks how,
  `starttls` or `tls`. There is no "off". Only `localhost` is spoken to in clear. In the cluster Mailpit refuses every
  command before STARTTLS, and the email server trusts that one certificate.
- **Pods on different machines talk through WireGuard**, which Cilium sets up by itself (one setting).

## Why

- WireGuard and not a certificate for each of our services: it covers every pod, also the ones that are not our code
  (Postgres, Redis, OPA, Vault), with no key for us to hand out. Who may talk to whom is not its job: the network rules
  and the signed tokens decide that, as before.
- Inside one machine nothing is encrypted, by design. Whoever can listen there is root on it and can read the programs'
  memory as well.
- No "off" for the mail server: such a switch gets used on the day a certificate runs out, and then stays.

## Consequences

- The load balancer does not check the pods' certificates, and AWS has no setting for it. So this stops somebody who
  listens, not somebody who can answer in a pod's place. In a VPC that takes control over the network itself.
- Between a machine itself and a pod on another machine there is no encryption (Cilium calls that part beta). In the test
  these were Cilium's own health checks, which carry no data.
- With a certificate, Keycloak's health port (9000) speaks HTTPS as well. The probes say so, or the pod would never have
  been ready.
- If the encrypted connection to the mail server fails, the email is not sent and the approval is used up, as with any
  other fault of the mail server. The person asks again.

## Checked

- The mail server, with real SMTP and real TLS: no offer of encryption, an unknown certificate, another server's and an
  expired one. In each case neither the login nor a word of the email left (tests/attacks/test_encrypted_connections.py).
- The whole chart on a small Kubernetes on one machine: two people signed in, signed an email with their passkeys and it
  arrived, with HTTPS up to every pod and STARTTLS to Mailpit. From the load balancer's address only the three HTTPS ports
  could be reached.
- Two machines in a small virtual machine, listening on the network between them. Without WireGuard a password sent from
  one pod to another could be read. With it every packet between the pods was encrypted, both ways, and the network rules
  still refused the pod that is not allowed. While one of the two machines was started again under constant requests,
  nothing went out in clear: Cilium loads its program for the network card before the first pod gets a network.
- Switched on in a cluster that is already running, it starts late: `cilium-dbg status` said Wireguard, and for more than a
  minute (on a very slow test machine) the packets still went out in clear. Our cluster has it from its first second.
- Not checked on AWS yet: the load balancer's health checks over HTTPS, and WireGuard with the pods' own AWS addresses
  (ENI mode). The kernel of the machines (Amazon Linux 2023, ARM) has WireGuard: it is in the package list.
