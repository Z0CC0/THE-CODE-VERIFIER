"""Il codice che si puo' riscrivere molto piu' corto: il motore dello strumento `semplifica`.

Ogni lingua ha il suo modulo; tutte danno `Proposta` (base.py): le righe da cambiare, il «dopo» gia' impaginato, quante
righe si tolgono, quanto e' sicuro il cambio e, se dipende da qualcosa, da che cosa. Il codice del progetto si legge e
basta: non viene mai eseguito.
"""

# Le regole con un «dopo» pronto, che si possono applicare; le funzioni gemelle si uniscono a mano (o le unisce Claude).
APPLICABILI = ("any-all", "first-match", "comprehension", "sum-count", "group-by", "stdlib", "lookup-table",
               "repeated-lines", "with-close", "promise-wrapper", "clippy-rewrite")
REGOLE = (*APPLICABILI, "twin-functions")
