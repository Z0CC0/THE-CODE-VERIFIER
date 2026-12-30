# Precisione

English: [PRECISION.md](PRECISION.md)

Quanti pericoli veri trova THE CODE VERIFIER, e quanti falsi allarmi da', su 494 pezzi di codice di cui si sa gia' la risposta: 247 hanno un pericolo vero, 247 sono sicuri. Misura della versione 1.2.2, del 30/12/2026.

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
| i primi 40 casi | 24 su 25 | 0 su 15 | 96 |
| i casi aggiunti | 44 su 44 | 0 su 47 | 100 |
| i casi alla cieca | 173 su 175 | 0 su 185 | 99 |
| altri linguaggi | 3 su 3 | - | - |
| **in tutto** | 244 su 247 | 0 su 247 | 99 |

| Tipo di pericolo | Pericoli trovati | Falsi allarmi |
|---|---|---|
| accessi | 3 su 4 | 0 su 2 |
| cifratura | 3 su 3 | 0 su 4 |
| codice | 23 su 23 | 0 su 24 |
| comandi | 36 su 36 | 0 su 31 |
| espressioni | 6 su 6 | 0 su 6 |
| indirizzi | 28 su 28 | 0 su 27 |
| modelli | 6 su 6 | 0 su 6 |
| oggetti | 2 su 2 | 0 su 1 |
| pagine | 28 su 28 | 0 su 31 |
| percorsi | 37 su 37 | 0 su 40 |
| reindirizzamenti | 20 su 22 | 0 su 23 |
| ricostruzione | 6 su 6 | 0 su 6 |
| sql | 46 su 46 | 0 su 46 |

| Strumento | Pericoli trovati | Trovati solo da lui | Falsi allarmi |
|---|---|---|---|
| `bandit` | 53 | 1 | 0 |
| `crittografia` | 3 | 1 | 0 |
| `flow` | 116 | 46 | 0 |
| `flow-js` | 106 | 48 | 0 |
| `opengrep` | 134 | 9 | 0 |
| `redos` | 2 | 2 | 0 |
| `web` | 12 | 2 | 0 |

Un caso puo' essere trovato da piu' strumenti: le righe dell'ultima tabella non si sommano.

Le versioni di prima, sugli stessi 494 casi e con gli stessi strumenti:

| Versione | Pericoli trovati | Falsi allarmi | Punteggio |
|---|---|---|---|
| 1.2.0 | 203 su 247 | 110 su 247 | 38 |
| 1.2.1 | 203 su 247 | 19 su 247 | 74 |
| 1.2.2 | 244 su 247 | 0 su 247 | 99 |

E sui 374 casi che c'erano gia' prima di questa versione:

| Versione | Pericoli trovati | Falsi allarmi | Punteggio |
|---|---|---|---|
| 1.2.0 | 166 su 187 | 83 su 187 | 44 |
| 1.2.1 | 166 su 187 | 2 su 187 | 88 |
| 1.2.2 | 186 su 187 | 0 su 187 | 99 |

## Solo coi controlli interni

Senza installare niente. JavaScript e TypeScript qui quasi non si leggono: per quelli servono `flow-js` o Opengrep.

| Casi | Pericoli trovati | Falsi allarmi | Punteggio |
|---|---|---|---|
| i primi 40 casi | 12 su 25 | 0 su 15 | 48 |
| i casi aggiunti | 28 su 44 | 1 su 47 | 62 |
| i casi alla cieca | 92 su 175 | 0 su 185 | 53 |
| altri linguaggi | 0 su 3 | - | - |
| **in tutto** | 132 su 247 | 1 su 247 | 53 |

| Tipo di pericolo | Pericoli trovati | Falsi allarmi |
|---|---|---|
| accessi | 2 su 4 | 0 su 2 |
| cifratura | 3 su 3 | 0 su 4 |
| codice | 12 su 23 | 0 su 24 |
| comandi | 19 su 36 | 0 su 31 |
| espressioni | 4 su 6 | 0 su 6 |
| indirizzi | 13 su 28 | 0 su 27 |
| modelli | 4 su 6 | 0 su 6 |
| oggetti | 0 su 2 | 0 su 1 |
| pagine | 13 su 28 | 0 su 31 |
| percorsi | 20 su 37 | 0 su 40 |
| reindirizzamenti | 16 su 22 | 1 su 23 |
| ricostruzione | 3 su 6 | 0 su 6 |
| sql | 23 su 46 | 0 su 46 |

| Strumento | Pericoli trovati | Trovati solo da lui | Falsi allarmi |
|---|---|---|---|
| `crittografia` | 3 | 3 | 0 |
| `flow` | 115 | 115 | 0 |
| `redos` | 2 | 2 | 0 |
| `web` | 12 | 12 | 1 |

## Il numero piu' vicino alla realta'

I numeri qui sopra sono migliori di quelli che si vedono su codice mai visto, perche' gli errori trovati sono poi stati corretti: guardando questi casi. I casi «alla cieca» li ha scritti, in piu' volte, un'AI che non aveva visto i controlli di TCV. Contano di piu' i numeri della **prima** volta, prima di qualsiasi correzione. Fino alla 1.2.1:

| Gruppo | Pericoli trovati, 1.2.0 e poi | Falsi allarmi, 1.2.0 | Falsi allarmi, la prima volta |
|---|---|---|---|
| primo, 70 casi | 33 su 35 | 19 su 35 | 7 su 35 |
| secondo, 90 casi | 31 su 40 | 17 su 50 | 6 su 50 |
| terzo, 80 casi | 33 su 40 | 18 su 40 | 8 su 40 |
| quarto, 80 casi tenuti chiusi | 25 su 40 | 18 su 40 | 9 su 40 |
| **insieme** | 122 su 155 | 72 su 165 | 30 su 165 |

Il quarto gruppo e' il piu' severo: chi ha corretto TCV non l'ha mai visto, 28 dei suoi 40 pericoli hanno un controllo che sembra bastare e non basta, e i suoi casi non stanno nel repository, cosi' si possono usare ancora.

Per la 1.2.2 si sono scritti altri due gruppi, meta' in Python e meta' in JavaScript e TypeScript: 43 dei loro 60 pericoli hanno un controllo che sembra bastare e non basta. Il quinto e' servito a correggere TCV. Il sesto e' rimasto chiuso fino a quando le correzioni erano finite, ed e' stato aperto una volta sola:

| Gruppo | Pericoli trovati, 1.2.1 | Falsi allarmi, 1.2.1 | Pericoli trovati, 1.2.2 la prima volta | Falsi allarmi, 1.2.2 la prima volta |
|---|---|---|---|---|
| quinto, 60 casi per correggere | 20 su 30 | 9 su 30 | - | - |
| sesto, 60 casi tenuti chiusi | 17 su 30 | 7 su 30 | 27 su 30 | 4 su 30 |

Dopo quella prima volta si sono corrette anche le cause dei sette errori del sesto gruppo: per questo nelle tabelle in alto i suoi numeri sono migliori.

Il quarto gruppo, che e' ancora chiuso, e' stato contato di nuovo a 1.2.2 finita: 36 pericoli trovati su 40 (erano 25) e 4 falsi allarmi su 40 (erano 9).

Su codice nuovo, quindi, ci si puo' aspettare circa un falso allarme ogni nove punti sicuri, non zero, e fra i pericoli scritti per ingannare ne sfugge almeno uno su dieci. Sono gruppi piccoli: con 70 pericoli e 70 punti sicuri, qualche caso in piu' o in meno e' normale.

## Cosa questa misura non dice

- I casi sono piccoli, quasi sempre un file solo. In un programma grande i dati fanno piu' strada e TCV ne perde di piu'.
- Li abbiamo scritti noi, e molti si sono guardati mentre si correggeva. Quelli alla cieca sono alla cieca solo la prima volta.
- Meta' pericolosi e meta' sicuri non e' la proporzione di un progetto vero, dove i punti sicuri sono molti di piu': li' i falsi allarmi pesano di piu' che qui.
- Coprono Python e JavaScript/TypeScript; degli altri linguaggi ci sono solo tre casi, tutti pericolosi. Non misurano segreti, dipendenze, configurazioni ne' qualita'.
- Tre pericoli non si trovano ancora: un dato letto senza controllare di chi e' (`idor.py`), un redirect aperto in un server che risponde solo a questo computer (`uscite.py`: c'e' nel report, ma con gravita' bassa), un indirizzo con una barra rovescia (`campagne.py`, vedi l'ultimo punto). Coi soli controlli interni quelli mancati sono di piu': l'elenco e' in `attesi.json`.
- Le regole di Opengrep arrivano dal suo catalogo e cambiano nel tempo: con un'altra versione i numeri possono muoversi di qualche caso. Questi sono fatti con il motore di Semgrep, che TCV usa quando Opengrep non c'e'.
- Un sito controllato con un elenco e' considerato sicuro anche se poi si usa l'indirizzo cosi' come e' arrivato. Alcuni programmi leggono un indirizzo scritto male (con una barra rovescia) in modo diverso da chi lo controlla: ricomporlo dal sito controllato e' piu' sicuro.
