# Come contribuire a spiega-errore

Grazie per il tempo che vuoi dedicare a questo progetto.
Lo scopo è aiutare chi impara Python. Ogni contributo deve essere chiaro.

## Come provare il progetto

1. Clona il progetto:

       git clone https://github.com/<utente>/spiega-errore.git
       cd spiega-errore

2. Lancia i test:

       python -m unittest

Se tutti i test passano, sei pronto a modificare il codice.

## Come aggiungere una nuova regola di sicurezza

1. Scegli il codice SECxxx successivo (per esempio SEC020).
   Cerca il numero CWE giusto su cwe.mitre.org.

2. Aggiungi la voce in `regole_sicurezza.py`.
   Usa le chiavi: titolo, gravita, cwe, cosa, sbagliato, giusto e opzioni.
   Opzioni è una lista di dizionari, ognuno con le chiavi se e come.

3. Aggiungi il riconoscimento in `sicurezza.py`.
   Di solito si fa in `controlla_chiamata`, in `controlla_assegnazione`
   o in una funzione simile. Il codice deve leggere il testo con il modulo ast,
   senza eseguirlo.

4. Crea `esempi/esempio_SECxxx.py`.
   Il file deve far scattare SOLO quella regola. Non deve far scattare le altre.

5. Aggiungi i test in `test_sicurezza.py`.
   Scrivi un test per il caso insicuro, che deve far scattare la regola.
   Scrivi anche un test per un caso sicuro, che NON deve far scattare la regola.

6. Lancia i test:

       python -m unittest

## Regole del progetto

- Solo difesa e insegnamento. Non inserire exploit né payload di attacco.
- Usa un linguaggio semplice, adatto a chi inizia.
- Ogni regola deve avere un caso sicuro e le opzioni "se intendevi questo".
- Meglio pochi falsi allarmi che tanti. Se un controllo non è sicuro, non aggiungerlo.
- Il progetto è in italiano.

## Come segnalare un problema

Apri una issue su GitHub e scegli il modello giusto:

- Nuova regola: per proporre una pratica insicura da controllare.
- Falso allarme: per dire che il codice sicuro è stato segnalato come pericoloso.

## Licenza

Il progetto usa la licenza MIT. Vedi il file LICENSE.
