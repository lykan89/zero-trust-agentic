// The approval page (services/approval_page/main.py). Every text of others goes in with textContent. The access token
// stays in this variable: after a reload the browser signs in at Keycloak again, which asks for no password then.
"use strict";

let token = null;
const at = (id) => document.getElementById(id);

function say(text, wrong = false) {
  at("message").textContent = text;
  at("message").classList.toggle("wrong", wrong);
  at("message").hidden = !text;
}

const base64url = (bytes) =>
  btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));

class Refused extends Error {
  constructor(status, text) { super(text); this.status = status; }
}

async function ask(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const answer = await fetch(path, { method, headers, body: body && JSON.stringify(body), cache: "no-store" });
  const said = await answer.json().catch(() => ({}));
  if (!answer.ok) {
    throw new Refused(answer.status, typeof said.detail === "string" ? said.detail : `HTTP ${answer.status}`);
  }
  return said;
}

// ---- signing in: authorization code + PKCE. sessionStorage is this origin's own, and this tab's.

async function signIn(passwordAgain = false) {
  const state = random();
  const verifier = random();
  sessionStorage.setItem("sign-in", JSON.stringify({ state, verifier }));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const query = new URLSearchParams({
    state, code_challenge: base64url(new Uint8Array(digest)), password_again: passwordAgain,
  });
  location.assign(`/sign-in?${query}`);   // this page's server sends the browser on: no address from an answer is opened
}

async function comeBack(query) {
  const mine = JSON.parse(sessionStorage.getItem("sign-in") || "null");
  sessionStorage.removeItem("sign-in");
  history.replaceState(null, "", "/");
  if (!query.get("code") || !mine || query.get("state") !== mine.state) {
    throw new Refused(401, "That sign-in did not work.");
  }
  token = (await ask("POST", "/session", { code: query.get("code"), code_verifier: mine.verifier })).access_token;
}

// ---- what waits

function card(email, hasPasskey) {
  const one = at("email").content.cloneNode(true).firstElementChild;
  const part = (name) => one.querySelector(`.${name}`);
  part("asked").textContent = email.own
    ? "You asked the assistant to send this email."
    : `${email.asked_by} asked the assistant to send this email, and signed it.`;
  for (const name of ["to", "subject", "body"]) part(name).textContent = email[name];
  if (email.hidden_characters) {
    part("hidden-characters").textContent = `Careful: ${email.hidden_characters} characters in this email are ` +
      "normally invisible. They are written out here as [U+...].";
    part("hidden-characters").hidden = false;
  }
  part("sign").disabled = !hasPasskey;
  part("sign").addEventListener("click", () => attempt(part("sign"), async () => {
    const signed = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(email.options),
    });
    await ask("POST", `/emails/${email.id}/signature`, signed.toJSON());
    one.remove();   // not show(): if that failed, the page would say that nothing was signed
    at("none").hidden = at("emails").childElementCount > 0;
    say('Signed, but not sent yet. Go back to the chat and press "Approve and send" there.');
  }));
  return one;
}

async function show() {
  const waiting = await ask("GET", "/emails");
  at("who").textContent = `Signed in as ${waiting.name} (${waiting.user}, ${waiting.company}).`;
  at("setup").hidden = waiting.has_passkey;
  at("password").hidden = waiting.may_add_passkey;
  at("create").hidden = !waiting.may_add_passkey;
  at("emails").replaceChildren(...waiting.emails.map((email) => card(email, waiting.has_passkey)));
  at("none").hidden = waiting.emails.length > 0;
  at("reload").hidden = false;
}

async function createPasskey() {
  const options = await ask("POST", "/passkeys/options");
  const made = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
  });
  await ask("POST", "/passkeys", made.toJSON());
  await show();
  say("Your passkey is set up.");
}

// ---- buttons

async function attempt(button, action) {
  say("");
  button.disabled = true;
  try {
    await action();
  } catch (error) {
    if (error instanceof Refused && error.status === 401) {
      say("Your sign-in here has run out. Sign in again; nothing was signed.", true);
      at("again").hidden = false;
    } else if (error instanceof DOMException && /certificate/i.test(error.message)) {   // Chrome, Edge, Brave (B-293)
      say("Your browser doesn't trust the certificate of this page, so it offers no passkey. Once this computer trusts " +
          "it, restart the browser and try again.", true);
    } else if (error instanceof DOMException) {   // cancelled, timed out, or the device has no such passkey
      say("The passkey was not used, so nothing has changed. Try again.", true);
    } else {
      say(error.message, true);
    }
  } finally {
    button.disabled = false;
  }
}

async function start() {
  if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) {
    at("who").textContent = "";
    say("This browser is too old for this page, or the page was not opened over a safe connection.", true);
    return;
  }
  at("again").addEventListener("click", () => attempt(at("again"), signIn));
  at("password").addEventListener("click", () => attempt(at("password"), () => signIn(true)));
  at("create").addEventListener("click", () => attempt(at("create"), createPasskey));
  at("reload").addEventListener("click", () => attempt(at("reload"), show));
  const query = new URLSearchParams(location.search);
  try {
    if (!query.has("state")) return await signIn();
    await comeBack(query);
    await show();
  } catch (error) {
    at("who").textContent = "You are not signed in.";
    say(error.message, true);
    at("again").hidden = false;
  }
}

start().catch((error) => say(error.message, true));
