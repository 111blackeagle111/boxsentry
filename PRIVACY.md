# BoxSentry — Privacy Policy

*[Italiano più sotto](#informativa-sulla-privacy)*

Last updated: 14 December 2026

BoxSentry is a free, open-source security and privacy checker for Windows, macOS and Linux, developed by Marco Giannini (Marco's Box). This policy covers the desktop program published at https://github.com/marcogiannini/boxsentry.

## Summary

- BoxSentry has **no accounts, no ads, no telemetry and no usage statistics**.
- The author **does not collect, receive or store any data** about you or your computer. There is no BoxSentry server.
- All checks of the computer (system, access and data, browsers, privacy, network settings) run **locally**. Results, settings and scan history are saved only on your computer.
- BoxSentry **never changes your system on its own**: it only reads settings and suggests what to do.

## When BoxSentry connects to the Internet

BoxSentry contacts third-party services only to perform checks that you start, or features that you turn on. Only the minimum data needed for each check is sent:

| Feature | Service | Data sent |
|---|---|---|
| Email in data breaches (on request) | XposedOrNot, LeakCheck | the email address you type |
| Stolen password check (on request) | Have I Been Pwned (Pwned Passwords) | only the first 5 characters of the password's SHA-1 hash (k-anonymity); the password never leaves the computer |
| Disposable email check | GitHub (public list download) | nothing personal |
| Public IP and exposed ports | ipify, Shodan InternetDB | your public IP address |
| Network information | Team Cymru (DNS), Google / Cloudflare DNS-over-HTTPS | your public IP address or the names being checked |
| DNS hijack check | Google / Cloudflare DNS-over-HTTPS | fixed test names |
| Speed test (on request) | Cloudflare (speed.cloudflare.com) | test traffic only |
| Link check (on request) | OpenPhish, Phishing Army (list download), rdap.org, the link shortener (to read the destination) | the domain of the link; the site itself is never opened |
| Domain email security (on request) | Google / Cloudflare DNS-over-HTTPS | the domain you type |
| File check (on request) | CIRCL hashlookup, Team Cymru | only the file's hash, never the file |
| Browser and system version checks | Mozilla, Google, Vivaldi, endoflife.date | nothing personal (public version lists) |
| Update check (can be turned off in Settings) | GitHub API | nothing personal |

These services have their own privacy policies. BoxSentry does not send them any identifier other than the data listed above and the normal information of an HTTPS request (such as your IP address).

Links shown in the results (for example VirusTotal or OpenStreetMap) are opened in your browser only if you click them.

## Automatic scan and notifications

If you turn on the scheduled scan, BoxSentry runs the same checks in the background through the system scheduler and shows local notifications. Watched email addresses are checked with the same services listed above. You can turn this off at any time in Settings.

## Code signing

Windows releases are signed with a certificate provided by SignPath Foundation. Only files built by GitHub Actions from this repository are signed.

## Contact

Questions about this policy: open an issue at https://github.com/marcogiannini/boxsentry/issues or write through https://www.marcosbox.com.

---

# Informativa sulla privacy

Ultimo aggiornamento: 14 dicembre 2026

BoxSentry è un programma gratuito e open source per il controllo di sicurezza e privacy di Windows, macOS e Linux, sviluppato da Marco Giannini (Marco's Box).

- **Nessun account, nessuna pubblicità, nessuna telemetria e nessuna statistica d'uso.**
- L'autore **non raccoglie, non riceve e non conserva alcun dato** su di te o sul tuo computer. Non esiste un server di BoxSentry.
- I controlli del computer avvengono **in locale**; risultati, impostazioni e cronologia restano solo sul tuo computer.
- BoxSentry **non modifica mai il sistema da solo**: legge le impostazioni e suggerisce cosa fare.
- I servizi esterni vengono contattati solo per i controlli che avvii tu o per le funzioni che attivi, inviando solo i dati necessari: l'email da cercare (XposedOrNot, LeakCheck), i primi 5 caratteri dell'impronta SHA-1 della password (Have I Been Pwned), il tuo IP pubblico (ipify, Shodan InternetDB, Team Cymru), il dominio di un link (liste di phishing, rdap.org), l'impronta di un file (CIRCL, Team Cymru). L'elenco completo è nella tabella in inglese qui sopra.
- Il controllo degli aggiornamenti contatta GitHub e si può disattivare nelle Impostazioni.

Per domande: https://github.com/marcogiannini/boxsentry/issues oppure https://www.marcosbox.com.
