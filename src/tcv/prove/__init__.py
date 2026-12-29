"""Perche' un'operazione segnalata e' gia' sicura: le prove che fanno scendere un risultato a informativo.

`flow` e `flow-js` cercano i percorsi pericolosi; qui si guarda il contrario: l'operazione indicata da un risultato (di
Opengrep, di bandit, di ruff o di flow) riceve solo dati gia' resi sicuri? La risposta e' un motivo preciso, con la
riga del controllo, oppure niente. Il silenzio di flow non e' una prova.

- dominio.py: cosa si puo' provare di un testo, e per quale pericolo ogni prova vale;
- cammino.py e libreria.py: il cammino dentro una funzione Python e cio' che provano le librerie;
- python.py: da dove parte il cammino (rotte, decoratori, modelli, chi chiama) e la domanda finale;
- operazioni.py: dal punto segnalato alle espressioni da provare."""
