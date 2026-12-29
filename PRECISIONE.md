# Precisione

English: [PRECISIONE.en.md](PRECISIONE.en.md)

Quanti pericoli veri trova THE CODE VERIFIER, e quanti falsi allarmi da', su 374 pezzi di codice di cui si sa gia' la risposta: 187 hanno un pericolo vero, 187 sono sicuri. Misura della versione 1.2.1, del 29/12/2026.

I numeri si rifanno con un comando, dalla cartella del repository:

```
python tests/misura/misura.py                   # solo i controlli interni, niente da installare
python tests/misura/misura.py --con opengrep    # anche Opengrep, bandit e il lettore di JavaScript
```

I casi sono in `tests/misura/casi/`, la risposta giusta di ognuno in `tests/misura/verita.json`, i numeri attesi in `tests/misura/attesi.json`. A ogni modifica il conto si rifa' su GitHub, e se anche un solo caso va peggio il controllo fallisce.

## Come si conta

- Un caso e' segnalato se ha almeno un risultato di sicurezza attivo di gravita' media o piu'. Gli informativi non contano: restano nel report con la nota che dice perche' sono scesi.
- **Pericoli trovati**: i casi pericolosi segnalati. **Falsi allarmi**: i casi sicuri segnalati lo stesso.
- **Punteggio**: la percentuale dei pericoli trovati meno la percentuale dei falsi allarmi. 100 e' perfetto; uno strumento che segnala tutto, o niente, prende 0.
- `server-aperti` (un server che ascolta su tutta la rete) conta solo nei casi che parlano di quello: ha ragione, ma non dice niente sulla query o sul file del caso.

## Con Opengrep, bandit e il lettore di JavaScript

| Casi | Pericoli trovati | Falsi allarmi | Punteggio |
|---|---|---|---|
| i primi 40 casi | 22 su 25 | 0 su 15 | 88 |
| i casi aggiunti | 44 su 44 | 0 su 47 | 100 |
| i casi alla cieca | 97 su 115 | 2 su 125 | 83 |
| altri linguaggi | 3 su 3 | - | - |
| **in tutto** | 166 su 187 | 2 su 187 | 88 |

| Tipo di pericolo | Pericoli trovati | Falsi allarmi |
|---|---|---|
| accessi | 3 su 4 | 0 su 2 |
| cifratura | 3 su 3 | 0 su 4 |
| codice | 17 su 17 | 1 su 18 |
| comandi | 28 su 30 | 0 su 25 |
| indirizzi | 18 su 22 | 1 su 21 |
| oggetti | 1 su 2 | 0 su 1 |
| pagine | 18 su 22 | 0 su 25 |
| percorsi | 27 su 31 | 0 su 34 |
| reindirizzamenti | 14 su 16 | 0 su 17 |
| sql | 37 su 40 | 0 su 40 |

| Strumento | Pericoli trovati | Trovati solo da lui | Falsi allarmi |
|---|---|---|---|
| `bandit` | 46 | 2 | 0 |
| `crittografia` | 3 | 1 | 0 |
| `flow` | 63 | 20 | 1 |
| `flow-js` | 65 | 20 | 1 |
| `opengrep` | 114 | 20 | 1 |
| `web` | 9 | 0 | 0 |

Un caso puo' essere trovato da piu' strumenti: le righe dell'ultima tabella non si sommano.

La versione 1.2.0, sugli stessi 374 casi e con gli stessi strumenti: gli stessi 166 pericoli, 83 falsi allarmi su 187, punteggio 44.

## Solo coi controlli interni

Senza installare niente. JavaScript e TypeScript qui quasi non si leggono: per quelli servono `flow-js` o Opengrep.

| Casi | Pericoli trovati | Falsi allarmi | Punteggio |
|---|---|---|---|
| i primi 40 casi | 12 su 25 | 0 su 15 | 48 |
| i casi aggiunti | 23 su 44 | 1 su 47 | 50 |
| i casi alla cieca | 40 su 115 | 1 su 125 | 34 |
| altri linguaggi | 0 su 3 | - | - |
| **in tutto** | 75 su 187 | 2 su 187 | 39 |

| Tipo di pericolo | Pericoli trovati | Falsi allarmi |
|---|---|---|
| accessi | 2 su 4 | 0 su 2 |
| cifratura | 3 su 3 | 0 su 4 |
| codice | 6 su 17 | 0 su 18 |
| comandi | 12 su 30 | 0 su 25 |
| indirizzi | 4 su 22 | 1 su 21 |
| oggetti | 0 su 2 | 0 su 1 |
| pagine | 6 su 22 | 0 su 25 |
| percorsi | 13 su 31 | 0 su 34 |
| reindirizzamenti | 11 su 16 | 1 su 17 |
| sql | 18 su 40 | 0 su 40 |

| Strumento | Pericoli trovati | Trovati solo da lui | Falsi allarmi |
|---|---|---|---|
| `crittografia` | 3 | 3 | 0 |
| `flow` | 63 | 63 | 1 |
| `web` | 9 | 9 | 1 |

## Il numero piu' vicino alla realta'

I numeri qui sopra sono migliori di quelli che si vedono su codice mai visto, perche' i falsi allarmi trovati sono poi stati corretti. I casi «alla cieca» li ha scritti, in tre volte, un'AI che non aveva visto i controlli di TCV. Contano di piu' i numeri della **prima** volta, prima di qualsiasi correzione:

| Gruppo | Pericoli trovati, 1.2.0 e poi | Falsi allarmi, 1.2.0 | Falsi allarmi, la prima volta |
|---|---|---|---|
| primo, 70 casi | 33 su 35 | 19 su 35 | 7 su 35 |
| secondo, 90 casi | 31 su 40 | 17 su 50 | 6 su 50 |
| terzo, 80 casi | 33 su 40 | 18 su 40 | 8 su 40 |
| quarto, 80 casi tenuti chiusi | 25 su 40 | 18 su 40 | 9 su 40 |
| **insieme** | 122 su 155 | 72 su 165 | 30 su 165 |

Il quarto gruppo e' il piu' severo: chi ha corretto TCV non l'ha mai visto, 28 dei suoi 40 pericoli hanno un controllo che sembra bastare e non basta, e i suoi casi non stanno nel repository, cosi' si possono usare ancora.

Su codice nuovo, quindi, ci si puo' aspettare circa un falso allarme ogni cinque o sei punti sicuri, non uno ogni cento, e fra i pericoli scritti per ingannare ne sfugge piu' di uno su tre.

## Cosa questa misura non dice

- I casi sono piccoli, quasi sempre un file solo. In un programma grande i dati fanno piu' strada e TCV ne perde di piu'.
- Li abbiamo scritti noi, e molti si sono guardati mentre si correggeva. Quelli alla cieca sono alla cieca solo la prima volta.
- Meta' pericolosi e meta' sicuri non e' la proporzione di un progetto vero, dove i punti sicuri sono molti di piu': li' i falsi allarmi pesano di piu' che qui.
- Coprono Python e JavaScript/TypeScript; degli altri linguaggi ci sono solo tre casi, tutti pericolosi. Non misurano segreti, dipendenze, configurazioni ne' qualita'.
- Tre pericoli dei primi 40 non si trovano ancora: un dato letto senza controllare di chi e' (`idor.py`), una ricerca in un database di documenti (`nosql.js`), due oggetti uniti in profondita' (`unione_profonda.js`). Gli altri mancati sono elencati in `attesi.json`.
- Le regole di Opengrep arrivano dal suo catalogo e cambiano nel tempo: con un'altra versione i numeri possono muoversi di qualche caso. Questi sono fatti con il motore di Semgrep, che TCV usa quando Opengrep non c'e'.
- Un sito controllato con un elenco e' considerato sicuro anche se poi si usa l'indirizzo cosi' come e' arrivato. Alcuni programmi leggono un indirizzo scritto male (con una barra rovescia) in modo diverso da chi lo controlla: ricomporlo dal sito controllato e' piu' sicuro.
