# Firma digitale di BoxSentry (SignPath Foundation)

Senza firma, ogni nuova versione di BoxSentry.exe è un programma "sconosciuto" per Windows SmartScreen e per gli antivirus (Bitdefender in testa): avvisi, blocchi e quarantene. Con la firma, la reputazione resta legata al certificato e si accumula da una versione all'altra.

[SignPath Foundation](https://signpath.org) offre gratis certificati di firma ai progetti open source. Il certificato resta a SignPath (non va gestito né custodito), e firma solo ciò che viene compilato da GitHub Actions a partire da questo repository.

## 1. Richiesta

Compila il modulo su https://signpath.org/apply. Requisiti principali, già soddisfatti da BoxSentry:
- licenza OSI (MIT);
- repository pubblico, con release compilate da GitHub Actions su runner di GitHub;
- programma già pubblicato e mantenuto;
- sezione "Firma del codice" nel README (c'è: vedi «Firma del codice» in fondo al README).

## 2. Configurazione su SignPath (dopo l'approvazione)

In app.signpath.io:
1. **Progetto** con slug `boxsentry`, collegato al repository `marcogiannini/boxsentry`.
2. **Trusted build system**: GitHub.com (aggiungilo al progetto).
3. **Artifact configuration** con slug `exe`: incolla il contenuto di `.signpath/artifact-configurations/exe.xml`.
4. **Artifact configuration** con slug `setup`: incolla `.signpath/artifact-configurations/setup.xml`.
5. **Signing policy** con slug `release-signing` (certificato di SignPath Foundation), con te come approvatore se vuoi approvare a mano ogni firma.
6. Crea un **utente CI** e copiane l'API token.

## 3. Configurazione su GitHub

Nel repository → Settings → Secrets and variables → Actions:
- **Variables** → `SIGNPATH_ORGANIZATION_ID` = l'ID della tua organizzazione SignPath;
- **Secrets** → `SIGNPATH_API_TOKEN` = il token dell'utente CI.

Fatto. Dalla release successiva il flusso `.github/workflows/release.yml` firma da solo `BoxSentry.exe` (portabile e installato) e l'installer `setup.exe`. Finché la variabile non c'è, i passaggi di firma vengono saltati e le build restano come oggi.

Dopo la prima release firmata puoi togliere dal README e dalle note delle release l'avviso su SmartScreen.
