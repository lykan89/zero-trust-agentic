"""The token service (ADR 0037): the one place that signs tool tokens and vouches for people.

    person's access token (Keycloak) --> run ticket --> tool token | delegation token | upload note | approval grant

It holds the Ed25519 key (services/auth/tokens.py) and the one database login that may call scope_proof() and add
approval grants (zta_tokens, seed/025). It gives a run ticket (services/auth/tickets.py) only for an access token it has
checked itself, and everything else only for a ticket. So code that runs in the API's process can do things for the
people who are signed in at that moment, and for nobody else.

    issue.py    what it gives, and for what
    main.py     the same over HTTP, as a process of its own (port 8516; in the cloud its own pod)
    client.py   the callers' side. TOKEN_SERVICE_URL set: over HTTP. Empty: issue.py is called right here, so the API's
                process holds the key as well: less to start while developing, and no protection against such code
"""
