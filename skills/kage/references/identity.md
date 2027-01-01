# Identity: accounts, personas, browser, mail, MFA

Contents: 1. Commands · 2. Secrets in requests · 3. Recipes

## 1. Commands
| Task | Command |
|---|---|
| accounts | `kage account new alice --target t.com --gen-password 24`, `account show alice`, `account totp alice` |
| personas | `kage account new bob && kage persona login bob --from LOGIN_ID` (needs the account; replays the recorded login as it is), `kage persona set bob --headers 'Cookie: sid=…'`, `kage persona login alice --from LOGIN_ID --body @tpl`; multi-step: `kage call persona.set '{"key":"a","steps":[{"from":GET_ID,"capture":[{"name":"csrf","from":{"kind":"body_regex","pattern":"csrf\" value=\"([^\"]+)"}}]},{"from":POST_ID,"body":"csrf={{var:csrf}}&u=a"}],"logged_out":{"body":"Sign in"}}'` (sends as `a` re-login once when a response matches) |
| secrets | `kage secret set LABEL VALUE`; `{{secret:LABEL}}` and `{{acct:alice.password}}` in sends; `kage vault audit` |
| browser | `kage browser new alice --account alice [--headed\|--headless]`, `open alice URL [--headed\|--headless]` (use `--headed` when a person has to log in), `start alice --headed --restart` (switches window mode on a running browser; session-only cookies are lost), `set alice --headed\|--headless` (changes the profile's default), `eval alice JS`, `shot alice`, `cookies alice`, `set cookies alice '[…]'`, `cdp alice Method '{…}'` (`new`, `start`, `open` return `"headless": true\|false` for the running window; in `browser ls`, `headless` is the setting and `window` is what a running one has; `kage://profile/NAME` works anywhere a name does) |
| mail | `kage mail new [--provider fumi\|oast] [--address ALIAS] [--domain D] [--account A]` (fumi registers the address; an alias off fumi's domains receives forwarded bug-bounty mail; oast takes `--domain` among the server's payload domains and a self-hosted Interactsh server takes mail on 25, 465 and 587, so its mailboxes work for sign-ups), `kage mail wait BOX --subject RE --timeout 50`, `kage mail read MSG`, `kage mail rm BOX` |
| passkeys | `kage passkey new alice --rp t.com`, `passkey sign alice --rp t.com --origin https://t.com --challenge B64` |
| captcha | `kage captcha detect ID` (or `--profile P`), `kage captcha solve --type turnstile --sitekey K --url U` (or `--profile P --inject`), `kage captcha usage` |

## 2. Secrets in requests
Vault values print masked (`‹password len=16 sha256:1a2b3c›`); `account reveal` is audited.
`{{acct:A.totp|hotp|recovery|password}}`, `{{secret:L}}`, `{{mail:BOX}}`, `{{oast}}` expand at send time.

## 3. Recipes
- **Signup**: `kage account new u1 --gen-password 20 --mailbox new --profile new`, fill the form
  with `browser open`/`eval`, `kage mail wait` for the code, then `kage persona login u1 --from ID`.
- **MFA**: `kage account otp add u1 --uri 'otpauth://…'` (or `--qr shot.png`), `account totp u1`;
  rollback tests with `kage account otp set u1 --counter N`.
- **Passkeys**: `passkey sign` overrides `--counter`, `--flags UP,UV,BE`, `--rp-id-hash`,
  `--origin`, `--user-handle` for rollback, flag, RP and swap tests.
- **Passkeys in a browser**: profiles linked to an account carry its ES256 passkeys in a virtual
  authenticator; registrations and counters sync back to the vault. Negative tests:
  `kage browser webauthn P --bad-uv` / `--bogus-signature`, then `--reset`.
- **Captcha**: key `kage secret set 2captcha.api_key K`; daily cap `captcha.cap` (exit 7 beyond).
- **SATO accounts**: `psql \copy (SELECT * FROM test_accounts) TO 'a.csv' CSV HEADER`, then
  `kage vault import sato --accounts a.csv --mailboxes m.csv --key secret.key`.
