"""Le prove in Python (tcv.prove): quando un controllo rende davvero sicura un'operazione, e quando sembra soltanto.

Prima i controlli che NON bastano: su questi un risultato non deve mai scendere. La riga dell'operazione e' quella con
il commento «# QUI»."""

import textwrap

import pytest

from tcv.lingua import M_
from tcv.prove.dominio import Motivo, Prova, prove_comuni, spiega
from tcv.prove.python import ProvePython

FLASK = """
import html, os, re, shlex, sqlite3, subprocess
from pathlib import Path
from urllib.parse import quote, urlparse
import contextlib
import datetime
import functools
import markupsafe
import requests
import shlex
import shutil
from django.http import HttpResponse
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from flask import jsonify, make_response, render_template_string, session
from urllib.parse import unquote
from werkzeug.utils import safe_join, secure_filename
from flask import Flask, abort, redirect, request
app = Flask(__name__)
db = sqlite3.connect('x.db')
BASE = '/srv/dati'
"""


def motivo(tipo: str, codice: str, **altri: str):
    testo = FLASK + textwrap.dedent(codice)
    righe = testo.splitlines()
    riga = next(i for i, r in enumerate(righe, 1) if "# QUI" in r)
    sorgenti = {"app.py": testo, **{k.replace("__", "/") + ".py": textwrap.dedent(v) for k, v in altri.items()}}
    trovato = ProvePython(sorgenti).motivo("app.py", tipo, (riga, None, riga, None))
    return None if trovato is None else str(trovato)


# Una classe che tiene la cartella e controlla i percorsi, usata piu' sotto da chi crea il server dentro una funzione.
ARCHIVIO = """
        class Archivio:
            def __init__(self, cartella):
                self.base = Path(cartella).resolve()

            def trova(self, nome):
                p = (self.base / nome).resolve()
                return p if p.is_relative_to(self.base) else None
        """
NON_BASTA = {
    "sito vuoto ammesso": ("redirect", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.netloc not in ('', 'a.example.com'):
                abort(400)
            x = request.args['u']
            return redirect(x)  # QUI
        """),
    "sito None ammesso": ("redirect", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in (None, 'a.example.com'):
                abort(400)
            x = request.args['u']
            return redirect(x)  # QUI
        """),
    "percorso di un altro indirizzo": ("url", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            z = urlsplit(request.args['z'])
            x = 'https://a.example.com' + z.path
            return requests.get(x, timeout=5).text  # QUI
        """),
    "percorso senza controllo del sito": ("url", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            x = 'https://a.example.com' + p.path
            return requests.get(x, timeout=5).text  # QUI
        """),
    "percorso e sito di due indirizzi": ("url", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            z = urlsplit(request.args['z'])
            x = f'https://{p.hostname}{z.path}'
            return requests.get(x, timeout=5).text  # QUI
        """),
    "query attaccata al sito": ("url", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            x = f'https://{p.hostname}{p.query}'
            return requests.get(x, timeout=5).text  # QUI
        """),
    "porta attaccata senza due punti": ("url", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            x = f'https://{p.hostname}{p.netloc}'
            return requests.get(x, timeout=5).text  # QUI
        """),
    "ricomposto con il sito non controllato": ("url", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.scheme != 'https':
                abort(400)
            x = urlunsplit(('https', p.hostname, p.path, p.query, ''))
            return requests.get(x, timeout=5).text  # QUI
        """),
    "ricomposto con netloc invece di hostname": ("url", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            x = urlunsplit(('https', p.netloc, p.path, p.query, ''))
            return requests.get(x, timeout=5).text  # QUI
        """),
    "ricomposto senza sito": ("redirect", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            x = urlunsplit(('', '', p.path, p.query, ''))
            return redirect(x)  # QUI
        """),
    "ricomposto con lo schema della richiesta": ("redirect", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            x = urlunsplit((p.scheme, '', p.path, p.query, ''))
            return redirect(x)  # QUI
        """),
    "classe con i siti dalla richiesta": ("redirect", """
        from urllib.parse import urlsplit
        class Meta:
            def __init__(self, siti):
                self.siti = frozenset(siti)
            def scegli(self, x):
                if urlsplit(x).hostname not in self.siti:
                    return '/'
                return x
        @app.get('/x')
        def x():
            m = Meta(request.args.getlist('s'))
            return redirect(m.scegli(request.args['u']))  # QUI
        """),
    "classe con l'insieme cambiato": ("redirect", """
        from urllib.parse import urlsplit
        class Meta:
            def __init__(self, siti):
                self.siti = set(siti)
            def aggiungi(self, x):
                self.siti.add(x)
            def scegli(self, x):
                if urlsplit(x).hostname not in self.siti:
                    return '/'
                return x
        meta = Meta(['a.example.com'])
        @app.get('/agg')
        def agg():
            meta.aggiungi(request.args['s'])
            return ''
        @app.get('/x')
        def x():
            return redirect(meta.scegli(request.args['u']))  # QUI
        """),
    "cartella e riserva, si usa altro": ("path", """
        @app.get('/x')
        def x():
            n = request.args.get('n') or 'indice'
            p = os.path.realpath(os.path.join('/srv/dati', n))
            if not p.startswith('/srv/dati' + os.sep):
                abort(400)
            return open('/srv/altro/' + n).read()  # QUI
        """),
    "cartella e riserva, senza separatore": ("path", """
        @app.get('/x')
        def x():
            n = request.args.get('n') or 'indice'
            p = os.path.realpath(os.path.join('/srv/dati', n))
            if not p.startswith('/srv/dati'):
                abort(400)
            return open(p).read()  # QUI
        """),
    "cartella e riserva, non risolto": ("path", """
        @app.get('/x')
        def x():
            n = request.args.get('n') or 'indice'
            p = os.path.join('/srv/dati', n)
            if not p.startswith('/srv/dati' + os.sep):
                abort(400)
            return open(p).read()  # QUI
        """),
    "ambiente senza autoescape": ("ambiente", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'))  # QUI
        """),
    "ambiente con autoescape falso": ("ambiente", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'), autoescape=False)  # QUI
        """),
    "ambiente con autoescape da fuori": ("ambiente", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'), autoescape=os.environ.get('E'))  # QUI
        """),
    "ambiente spento dopo": ("ambiente", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'), autoescape=True)  # QUI
        env.autoescape = False
        """),
    "modello della richiesta con autoescape": ("ambiente", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup

        @app.get('/x')
        def x():
            return Template(request.args['t'], autoescape=True).render()  # QUI
        """),
    "pagina con un testo dichiarato pronto": ("ambiente", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'), autoescape=True)

        @app.get('/x')
        def x():
            return env.get_template('a.html').render(n=Markup(request.args['n']))  # QUI
        """),
    "pagina di un ambiente aperto": ("ambiente", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'))

        @app.get('/x')
        def x():
            return env.get_template('a.html').render(n=request.args['n'])  # QUI
        """),
    "pagina di un file per una risposta": ("html", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        from flask import Response
        env = Environment(loader=FileSystemLoader('t'), autoescape=True)

        @app.get('/x')
        def x():
            return Response(env.get_template('a.html').render(n=request.args['n']))  # QUI
        """),
    "risposta html dichiarata": ("html", """
        from django.http import HttpResponse, HttpResponseBadRequest
        def vista(request):
            return HttpResponse(request.GET['q'], content_type='text/html')  # QUI
        """),
    "risposta svg": ("html", """
        from django.http import HttpResponse, HttpResponseBadRequest
        def vista(request):
            return HttpResponse(request.GET['q'], content_type='image/svg+xml')  # QUI
        """),
    "risposta col tipo dalla richiesta": ("html", """
        from django.http import HttpResponse, HttpResponseBadRequest
        def vista(request):
            return HttpResponse(request.GET['q'], content_type=request.GET['t'])  # QUI
        """),
    "risposta di errore col testo": ("html", """
        from django.http import HttpResponse, HttpResponseBadRequest
        def vista(request):
            return HttpResponseBadRequest('no: ' + request.GET['q'])  # QUI
        """),
    "firma di una parte del corpo": ("code", """
        import hmac, pickle
        K = os.environ['K'].encode()
        @app.get('/x')
        def x():
            dati = request.get_data()
            if not hmac.compare_digest(hmac.new(K, dati[:10], 'sha256').hexdigest(), request.headers['X']):
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "django Template con safe": ("html", """
        from django.http import HttpResponse
        from django.template import Context, Template
        PAGINA = Template('<p>{{ q|safe }}</p>')
        def vista(request):
            return HttpResponse(PAGINA.render(Context({'q': request.GET['q']})))  # QUI
        """),
    "django Template senza escape": ("html", """
        from django.http import HttpResponse
        from django.template import Context, Template
        PAGINA = Template('<p>{{ q }}</p>')
        def vista(request):
            return HttpResponse(PAGINA.render(Context({'q': request.GET['q']}, autoescape=False)))  # QUI
        """),
    "django Template in uno script": ("html", """
        from django.http import HttpResponse
        from django.template import Context, Template
        PAGINA = Template("<script>var q = '{{ q }}';</script>")
        def vista(request):
            return HttpResponse(PAGINA.render(Context({'q': request.GET['q']})))  # QUI
        """),
    "django Template in un href": ("html", """
        from django.http import HttpResponse
        from django.template import Context, Template
        PAGINA = Template('<a href="{{ q }}">vai</a>')
        def vista(request):
            return HttpResponse(PAGINA.render(Context({'q': request.GET['q']})))  # QUI
        """),
    "django Template con mark_safe": ("html", """
        from django.http import HttpResponse
        from django.template import Context, Template
        PAGINA = Template('<p>{{ q }}</p>')
        def vista(request):
            return HttpResponse(PAGINA.render(Context({'q': mark_safe(request.GET['q'])})))  # QUI
        """),
    "django Template con altro testo": ("html", """
        from django.http import HttpResponse
        from django.template import Context, Template
        PAGINA = Template('<p>{{ q }}</p>')
        def vista(request):
            return HttpResponse(PAGINA.render(Context({'q': 1})) + request.GET['q'])  # QUI
        """),
    "django Template composto": ("html", """
        from django.http import HttpResponse
        from django.template import Context, Template
        def vista(request):
            return HttpResponse(Template('<p>' + request.GET['q'] + '</p>').render(Context({})))  # QUI
        """),
    "jinja2 Template": ("html", """
        from jinja2 import Environment, Template, select_autoescape
        from markupsafe import Markup
        T = Template('<p>{{ q }}</p>')
        @app.get('/x')
        def x():
            return make_response(T.render(q=request.args['q']))  # QUI
        """),
    "jinja2 Environment senza escape": ("html", """
        from jinja2 import Environment, Template, select_autoescape
        from markupsafe import Markup
        T = Environment().from_string('<p>{{ q }}</p>')
        @app.get('/x')
        def x():
            return make_response(T.render(q=request.args['q']))  # QUI
        """),
    "jinja2 con Markup": ("html", """
        from jinja2 import Environment, Template, select_autoescape
        from markupsafe import Markup
        T = Environment(autoescape=True).from_string('<p>{{ q }}</p>')
        @app.get('/x')
        def x():
            return make_response(T.render(q=Markup(request.args['q'])))  # QUI
        """),
    "firma non guardata": ("code", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            corpo, firma = request.cookies['c'].split('.', 1)
            dati = base64.b64decode(corpo)
            hmac.compare_digest(hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest(), firma)
            return str(pickle.loads(dati))  # QUI
        """),
    "firma di altri dati": ("code", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            dati = base64.b64decode(request.cookies['c'])
            altri = base64.b64decode(request.cookies['d'])
            if not hmac.compare_digest(hmac.new(CHIAVE, altri, hashlib.sha256).hexdigest(), request.cookies['f']):
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "firma con chiave scritta": ("code", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            dati = base64.b64decode(request.cookies['c'])
            if not hmac.compare_digest(hmac.new(b'segreto', dati, hashlib.sha256).hexdigest(), request.cookies['f']):
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "firma con chiave dalla richiesta": ("code", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            dati = base64.b64decode(request.cookies['c'])
            if not hmac.compare_digest(hmac.new(request.cookies['k'].encode(), dati, hashlib.sha256).hexdigest(), request.cookies['f']):
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "firma dopo": ("code", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            dati = base64.b64decode(request.cookies['c'])
            x = pickle.loads(dati)  # QUI
            if not hmac.compare_digest(hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest(), request.cookies['f']):
                abort(403)
            return str(x)
        """),
    "solo un'impronta": ("code", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            dati = base64.b64decode(request.cookies['c'])
            if not hmac.compare_digest(hashlib.sha256(dati).hexdigest(), request.cookies['f']):
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "firma e poi comando": ("shell", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()
        def leggi(valore):
            corpo, firma = valore.split('.', 1)
            dati = base64.urlsafe_b64decode(corpo)
            attesa = hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(attesa, firma):
                return None
            return dati

        @app.get('/x')
        def x():
            dati = leggi(request.cookies['c'])
            if dati is None:
                abort(403)
            os.system('echo ' + dati.decode())  # QUI
            return ''
        """),
    "firma con riserva": ("code", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()
        def leggi(valore):
            corpo, firma = valore.split('.', 1)
            dati = base64.urlsafe_b64decode(corpo)
            attesa = hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(attesa, firma):
                return None
            return dati

        @app.get('/x')
        def x():
            dati = leggi(request.cookies['c']) or base64.b64decode(request.cookies['c'])
            return str(pickle.loads(dati))  # QUI
        """),
    "testo del programma con dato, tagliato": ("path", """
        @app.get('/x')
        def x():
            p = (os.environ['CARTELLA'] + request.args['n'])[3:]
            return open(p).read()  # QUI
        """),
    "cartella che sale di un piano": ("path", """
        @app.get('/x')
        def x():
            d = os.path.realpath(os.path.join(os.environ['CARTELLA'], os.path.basename(request.args['n'])))
            return open(os.path.join(d, 'config.txt')).read()  # QUI
        """),
    "aiutante che cambia il parametro": ("sql", """
        def valida(v):
            v = v.split(',')[0]
            return v in ('nome', 'data')
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            if not valida(o):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "aiutante con i parametri scambiati": ("sql", """
        def valida(a, b):
            return a in ('nome', 'data')
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            p = request.args.get('p', 'nome')
            if not valida(b=o, a=p):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "aiutante che dice sempre di si'": ("sql", """
        def valida(v):
            if v not in ('nome', 'data'):
                print('strano')
            return True
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            if not valida(o):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "aiutante e poi un altro valore": ("sql", """
        def valida(v):
            return v in ('nome', 'data')
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            if not valida(o):
                abort(400)
            o = request.args.get('p', 'nome')
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "coppia con il valore non controllato": ("sql", """
        def scegli(v):
            if v not in ('nome', 'data'):
                return False, v
            return True, v
        @app.get('/x')
        def x():
            ok, o = scegli(request.args['o'])
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "coppia scambiata": ("sql", """
        def scegli(v, w):
            if v not in ('nome', 'data'):
                return None, 'no'
            return w, v
        @app.get('/x')
        def x():
            o, ok = scegli(request.args['o'], request.args['p'])
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "redirect con doppia barra ammessa": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/[a-z0-9/-]*', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect con barra rovescia": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/[^/].*', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect con tabulazione": ("redirect", r"""
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/\s*[a-z]+', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect con prefisso che manca": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/?[a-z.]+', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect con search": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.search(r'/[a-z]+', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect aperto in fondo e vuoto": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.match(r'/', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect con alternativa": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/[a-z]+|.+', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect interno e altro attaccato": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/[a-z]*', u):
                abort(400)
            return redirect(u + request.args['v'])  # QUI
        """),
    "redirect interno tagliato": ("redirect", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/[a-z][a-z/]*', u):
                abort(400)
            return redirect(u[2:])  # QUI
        """),
    "django siti dalla richiesta": ("redirect", """
        from django.shortcuts import redirect as vai
        from django.utils.http import url_has_allowed_host_and_scheme
        def vista(request):
            u = request.GET['n']
            if not url_has_allowed_host_and_scheme(u, {request.GET['h']}):
                u = '/'
            return vai(u)  # QUI
        """),
    "django controllo non guardato": ("redirect", """
        from django.shortcuts import redirect as vai
        from django.utils.http import url_has_allowed_host_and_scheme
        def vista(request):
            u = request.GET['n']
            url_has_allowed_host_and_scheme(u, {request.get_host()})
            return vai(u)  # QUI
        """),
    "django controllo su un altro": ("redirect", """
        from django.shortcuts import redirect as vai
        from django.utils.http import url_has_allowed_host_and_scheme
        def vista(request):
            u = request.GET['n']
            if not url_has_allowed_host_and_scheme(request.GET['m'], {request.get_host()}):
                u = '/'
            return vai(u)  # QUI
        """),
    "gruppo che accetta tutto": ("sql", r"""
        @app.get('/x')
        def x():
            m = re.fullmatch(r'(\w+):(.*)', request.args['p'])
            return db.execute('select * from ' + m.group(2)).fetchall()  # QUI
        """),
    "gruppo e poi il testo intero": ("sql", r"""
        @app.get('/x')
        def x():
            m = re.match(r'(\w+)', request.args['p'])
            if not m:
                abort(400)
            return db.execute('select * from ' + request.args['p']).fetchall()  # QUI
        """),
    "gruppo sbagliato di uno": ("sql", """
        @app.get('/x')
        def x():
            m = re.search(r'([a-z]+)=((?:.|x)+)', request.args['p'])
            return db.execute('select * from ' + m[2]).fetchall()  # QUI
        """),
    "gruppo con DOTALL e punto": ("sql", """
        @app.get('/x')
        def x():
            m = re.search(r'a(.)b', request.args['p'], re.S)
            return db.execute("select * from t where a = '" + m[1] + "'").fetchall()  # QUI
        """),
    "gruppo con VERBOSE": ("sql", """
        @app.get('/x')
        def x():
            m = re.search(r'([a-z #]+)', request.args['p'], re.X)
            return db.execute('select * from ' + m[1]).fetchall()  # QUI
        """),
    "next con riserva dalla richiesta": ("sql", """
        @app.get('/x')
        def x():
            o = next((c for c in ('nome', 'data') if c == request.args['o']), request.args['o'])
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "next senza elenco": ("sql", """
        @app.get('/x')
        def x():
            o = next(c for c in request.args.getlist('o') if c != 'x')
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "g senza conversione": ("sql", """
        from functools import wraps
        from flask import g
        def anno(vista):
            @wraps(vista)
            def dentro(*a, **k):
                g.anno = request.args['anno']
                return vista(*a, **k)
            return dentro
        @app.get('/x')
        @anno
        def f():
            return db.execute(f'select * from t where anno = {g.anno}').fetchall()  # QUI
        """),
    "g scritto due volte": ("sql", """
        from functools import wraps
        from flask import g
        def anno(vista):
            @wraps(vista)
            def dentro(*a, **k):
                g.anno = int(request.args['anno'])
                return vista(*a, **k)
            return dentro
        @app.get('/x')
        @anno
        def f():
            return db.execute(f'select * from t where anno = {g.anno}').fetchall()  # QUI
        @app.before_request
        def prima():
            g.anno = request.args.get('anno')
        """),
    "g scritto con setattr": ("sql", """
        from functools import wraps
        from flask import g
        def anno(vista):
            @wraps(vista)
            def dentro(*a, **k):
                g.anno = int(request.args['anno'])
                return vista(*a, **k)
            return dentro
        @app.get('/x')
        @anno
        def f():
            return db.execute(f'select * from t where anno = {g.anno}').fetchall()  # QUI
        @app.before_request
        def prima():
            setattr(g, 'anno', request.args.get('anno'))
        """),
    "g in un ramo": ("sql", """
        from functools import wraps
        from flask import g
        def anno(vista):
            @wraps(vista)
            def dentro(*a, **k):
                g.anno = int(request.args['anno']) if 'n' in request.args else request.args['anno']
                return vista(*a, **k)
            return dentro
        @app.get('/x')
        @anno
        def f():
            return db.execute(f'select * from t where anno = {g.anno}').fetchall()  # QUI
        """),
    "testo a pezzi con un dato libero": ("html", """
        @app.get('/x')
        def x():
            n = request.args['n']
            pagina = ('<p>ciao</p>'
                      f'<p>{markupsafe.escape(n)}</p>'
                      f'<p>{n}</p>')  # QUI
            return make_response(pagina)
        """),
    "escape di un Markup": ("html", """
        @app.get('/x')
        def x():
            n = markupsafe.escape(markupsafe.Markup(request.args['n']))
            return '<p>' + n + '</p>'  # QUI
        """),
    "format_html di un mark_safe": ("html", """
        @app.get('/x')
        def x():
            return HttpResponse(format_html('<p>{}</p>', mark_safe(request.args['n'])))  # QUI
        """),
    "format_html in un href": ("html", """
        @app.get('/x')
        def x():
            return HttpResponse(format_html('<a href="{}">x</a>', request.args['n']))  # QUI
        """),
    "format_html col modello dalla richiesta": ("html", """
        @app.get('/x')
        def x():
            return HttpResponse(format_html(request.args['m'], 1))  # QUI
        """),
    "modello con safe": ("html", """
        @app.get('/x')
        def x():
            return render_template_string('<p>{{ n|safe }}</p>', n=request.args['n'])  # QUI
        """),
    "modello con safe, tipo modello": ("modello", """
        @app.get('/x')
        def x():
            return render_template_string('<p>{{ n|safe }}</p>', n=request.args['n'])  # QUI
        """),
    "modello con href": ("modello", """
        @app.get('/x')
        def x():
            return render_template_string('<a href="{{ n }}">x</a>', n=request.args['n'])  # QUI
        """),
    "modello composto con escape": ("modello", """
        @app.get('/x')
        def x():
            return render_template_string('<p>' + html.escape(request.args['n']) + '</p>')  # QUI
        """),
    "modello composto con escape, tipo html": ("html", """
        @app.get('/x')
        def x():
            return render_template_string('<p>' + html.escape(request.args['n']) + '</p>')  # QUI
        """),
    "modello con Markup passato": ("modello", """
        @app.get('/x')
        def x():
            return render_template_string('<p>{{ n }}</p>', n=markupsafe.Markup(request.args['n']))  # QUI
        """),
    "unicode_escape dopo l'escape": ("html", """
        @app.get('/x')
        def x():
            n = html.escape(request.args['n']).encode().decode('unicode_escape')
            return '<p>' + n + '</p>'  # QUI
        """),
    "unescape dopo l'escape": ("html", """
        @app.get('/x')
        def x():
            n = html.unescape(html.escape(request.args['n']))
            return '<p>' + n + '</p>'  # QUI
        """),
    "unquote dopo quote": ("url", """
        @app.get('/x')
        def x():
            n = unquote(quote(request.args['n'], safe=''))
            return requests.get('https://example.com' + n).text  # QUI
        """),
    "formato della data dalla richiesta": ("sql", """
        @app.get('/x')
        def x():
            o = datetime.datetime.now().strftime(request.args['f'])
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "cartella da cancellare col nome": ("path", """
        @app.get('/x')
        def x():
            shutil.rmtree(os.path.realpath(os.path.join(BASE, os.path.basename(request.args['n']))))  # QUI
            return ''
        """),
    "bash -c in una lista": ("shell", """
        @app.get('/x')
        def x():
            return subprocess.check_output(['bash', '-c', 'ls ' + request.args['n']])  # QUI
        """),
    "sh -c in una variabile": ("shell", """
        @app.get('/x')
        def x():
            a = ['sh', '-c', 'ls ' + request.args['n']]
            return subprocess.check_output(a)  # QUI
        """),
    "altra chiave": ("sql", """
        @app.get('/x')
        def x():
            if request.args['a'] not in ('n', 'd'):
                abort(400)
            o = request.args['b']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "controllata args, usata values": ("sql", """
        @app.get('/x')
        def x():
            if request.args.get('o') not in ('n', 'd'):
                abort(400)
            o = request.values['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "controllata args, usata form": ("sql", """
        @app.get('/x')
        def x():
            if request.args.get('o') not in ('n', 'd'):
                abort(400)
            o = request.form['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "get e poi getlist": ("sql", """
        @app.get('/x')
        def x():
            if request.args.get('o') not in ('n', 'd'):
                abort(400)
            o = request.args.getlist('o')[-1]
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "decoratore sopra la rotta": ("sql", """
        def solo(f):
            @functools.wraps(f)
            def dentro(*a, **k):
                if request.args['o'] not in ('n', 'd'):
                    abort(400)
                return f(*a, **k)
            return dentro
        @solo
        @app.get('/x')
        def x():
            o = request.args['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "solo in debug": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if app.debug:
                if o not in ('n', 'd'):
                    abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "errore ignorato": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            try:
                if o not in ('n', 'd'):
                    raise ValueError
            except ValueError:
                pass
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "errore scritto nel registro": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            try:
                if o not in ('n', 'd'):
                    raise ValueError
            except ValueError as e:
                app.logger.warning(e)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "manca il return": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in ('n', 'd'):
                jsonify(errore='no')
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "suppress": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            with contextlib.suppress(ValueError):
                if o not in ('n', 'd'):
                    raise ValueError
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "get con se stesso": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            o = {'n': 'nome'}.get(o, o)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "mappa di modulo con se stesso": ("sql", """
        MAPPA = {'n': 'nome'}
        @app.get('/x')
        def x():
            o = request.args['o']
            o = MAPPA.get(o, o)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "mappa e or": ("sql", """
        MAPPA = {'n': 'nome'}
        @app.get('/x')
        def x():
            o = MAPPA.get(request.args['o']) or request.args['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "setdefault": ("sql", """
        MAPPA = {'n': 'nome'}
        @app.get('/x')
        def x():
            o = request.args['o']
            o = MAPPA.setdefault(o, o)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "riserva dalla richiesta": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            o = o if o in ('n', 'd') else request.args['p']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "oppure forza": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o in ('n', 'd') or request.args.get('forza'):
                return db.execute('select * from t order by ' + o).fetchall()  # QUI
            abort(400)
        """),
    "due nomi con and": ("sql", """
        @app.get('/x')
        def x():
            o, p = request.args['o'], request.args['p']
            if o not in ('n', 'd') and p not in ('n', 'd'):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "ciclo con i valori": ("sql", """
        @app.get('/x')
        def x():
            parti = []
            for k, v in request.args.items():
                if k not in ('n', 'd'):
                    continue
                parti.append(k + '=' + v)
            return db.execute('select * from t where ' + ' and '.join(parti)).fetchall()  # QUI
        """),
    "niente .. ma assoluto, Path": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if '..' in n:
                abort(400)
            return (Path(BASE) / n).read_text()  # QUI
        """),
    "non assoluto ma ..": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if n.startswith('/'):
                abort(400)
            return open(os.path.join(BASE, n)).read()  # QUI
        """),
    "netloc spezzato": ("url", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if urlparse(u).netloc.split(':')[0] != 'example.com':
                abort(400)
            return requests.get(u).text  # QUI
        """),
    "inizio del sito senza barra": ("url", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not u.startswith('https://example.com'):
                abort(400)
            return requests.get(u).text  # QUI
        """),
    "pezzo davanti al sito": ("url", """
        @app.get('/x')
        def x():
            return requests.get(f"https://{request.args['s']}.example.com/").text  # QUI
        """),
    "pezzo subito dopo il sito": ("url", """
        @app.get('/x')
        def x():
            return requests.get(f"https://example.com{request.args['s']}").text  # QUI
        """),
    "re.sub col conto": ("shell", """
        @app.get('/x')
        def x():
            n = re.sub(r'[^a-z]', '', request.args['n'], 1)
            return os.popen('ls ' + n).read()  # QUI
        """),
    "re.sub coi flag al posto del conto": ("shell", """
        @app.get('/x')
        def x():
            n = re.sub(r'[^a-z]', '', request.args['n'], re.I)
            return os.popen('ls ' + n).read()  # QUI
        """),
    "re.search": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if not re.search(r'[a-z]+$', o):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "re con alternativa": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if not re.match(r'^nome|data$', o):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "confronto con in al contrario": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if 'nome' not in o:
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "in dentro un testo": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in 'nome, data':
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "controllo sul testo minuscolo": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if os.path.basename(n) != n.lower():
                pass
            return open(BASE + '/' + n).read()  # QUI
        """),
    "basename vuoto diverso": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if os.path.basename(n) == '':
                abort(400)
            return open(BASE + '/' + n).read()  # QUI
        """),
    "islink": ("path", """
        @app.get('/x')
        def x():
            p = os.path.join(BASE, request.args['n'])
            if os.path.islink(p) or not os.path.exists(p):
                abort(400)
            return open(p).read()  # QUI
        """),
    "is_relative_to senza resolve": ("path", """
        @app.get('/x')
        def x():
            p = Path(BASE) / request.args['n']
            if not p.is_relative_to(BASE):
                abort(400)
            return p.read_text()  # QUI
        """),
    "relative_to dentro un altro try": ("path", """
        @app.get('/x')
        def x():
            p = (Path(BASE) / request.args['n']).resolve()
            try:
                p.relative_to(BASE)
            except ValueError:
                app.logger.info('fuori')
            return p.read_text()  # QUI
        """),
    "commonpath contro il primo pezzo": ("path", """
        @app.get('/x')
        def x():
            p = os.path.realpath(os.path.join(BASE, request.args['n']))
            if os.path.commonpath([BASE, p]) != '/':
                pass
            return open(p).read()  # QUI
        """),
    "variabile globale": ("sql", """
        ORDINE = 'nome'
        @app.post('/y')
        def y():
            global ORDINE
            ORDINE = request.form['o']
            return ''
        @app.get('/x')
        def x():
            return db.execute('select * from t order by ' + ORDINE).fetchall()  # QUI
        """),
    "campo di classe messo da un'altra rotta": ("sql", """
        class Stato:
            ordine = 'nome'
        @app.post('/y')
        def y():
            Stato.ordine = request.form['o']
            return ''
        @app.get('/x')
        def x():
            return db.execute('select * from t order by ' + Stato.ordine).fetchall()  # QUI
        """),
    "globals()": ("sql", """
        ORDINE = 'nome'
        @app.post('/y')
        def y():
            globals()['ORDINE'] = request.form['o']
            return ''
        @app.get('/x')
        def x():
            return db.execute('select * from t order by ' + ORDINE).fetchall()  # QUI
        """),
    "file scritto dalla richiesta": ("sql", """
        @app.get('/x')
        def x():
            o = open('ordine.txt').read()
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "sessione": ("sql", """
        @app.get('/x')
        def x():
            o = session['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "dato dal database": ("sql", """
        @app.get('/x')
        def x():
            o = db.execute('select o from u').fetchone()[0]
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "intestazione": ("shell", """
        @app.get('/x')
        def x():
            return os.popen('ping ' + request.headers['Host']).read()  # QUI
        """),
    "variabile d'ambiente": ("shell", """
        @app.get('/x')
        def x():
            return os.popen('ls ' + os.environ['QUERY_STRING']).read()  # QUI
        """),
    "any con generatore": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if not any(c in o for c in ('nome', 'data')):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "len": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if len(o) > 10:
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "isinstance": ("sql", """
        @app.get('/x')
        def x():
            o = request.get_json()['o']
            if not isinstance(o, str):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "match con caso libero": ("sql", """
        @app.get('/x')
        def x():
            match request.args['o']:
                case 'nome' | 'data' as o:
                    pass
                case o:
                    pass
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "finally": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            try:
                if o not in ('n', 'd'):
                    abort(400)
            finally:
                return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "while": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            while o not in ('n', 'd'):
                o = o[1:]
                if len(o) < 3:
                    break
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "elenco copiato e allungato": ("sql", """
        @app.get('/x')
        def x():
            ok = ['n', 'd']
            ok += request.args.getlist('ok')
            o = request.args['o']
            if o not in ok:
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "elenco con la richiesta dentro": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in ('n', 'd', request.args['p']):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "tupla scordata": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in ('nome data'):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "due funzioni dalla stessa fabbrica": ("sql", """
        def in_elenco(elenco):
            def ok(x):
                return x in elenco
            return ok
        buona = in_elenco(('nome', 'data'))
        @app.get('/x')
        def x():
            cattiva = in_elenco(request.args.getlist('colonne'))
            if not cattiva(request.args['o']):
                abort(400)
            return db.execute('select * from t order by ' + request.args['o']).fetchall()  # QUI
        """),
    "nessun controllo": ("sql", """
        @app.get('/x')
        def x():
            return str(db.execute("select * from t where n='%s'" % request.args['n']).fetchall())  # QUI
        """),
    "prefisso senza separatore": ("path", """
        @app.get('/x')
        def x():
            p = os.path.realpath(os.path.join(BASE, request.args['n']))
            if not p.startswith(BASE):
                abort(403)
            return open(p).read()  # QUI
        """),
    "prefisso controllato sul percorso non risolto": ("path", """
        @app.get('/x')
        def x():
            p = os.path.join(BASE, request.args['n'])
            if not p.startswith(BASE + os.sep):
                abort(403)
            return open(p).read()  # QUI
        """),
    "commonprefix confronta le lettere, non le cartelle": ("path", """
        @app.get('/x')
        def x():
            p = os.path.realpath(os.path.join(BASE, request.args['n']))
            if os.path.commonprefix([BASE, p]) != BASE:
                abort(403)
            return open(p).read()  # QUI
        """),
    "../ tolto una volta sola": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n'].replace('../', '')
            return open('dati/' + n).read()  # QUI
        """),
    "niente .. ma un percorso assoluto passa da join": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if '..' in n:
                abort(400)
            return open(os.path.join(BASE, n)).read()  # QUI
        """),
    "controllo dopo l'uso": ("path", """
        @app.get('/x')
        def x():
            p = (Path(BASE) / request.args['n']).resolve()
            testo = p.read_text()  # QUI
            if not p.is_relative_to(BASE):
                abort(403)
            return testo
        """),
    "elenco controllato dopo l'uso": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            righe = db.execute('select * from t order by ' + o).fetchall()  # QUI
            if o not in ('nome', 'data'):
                abort(400)
            return str(righe)
        """),
    "controllo in un ramo che non copre l'uso": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if request.args.get('ordinato'):
                if o not in ('nome', 'data'):
                    abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "il controllo scrive e basta": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in ('nome', 'data'):
                print('valore strano')
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "variabile cambiata dopo il controllo": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in ('nome', 'data'):
                abort(400)
            o = request.args['verso']
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "int() su un altro pezzo": ("sql", """
        @app.get('/x')
        def x():
            n = int(request.args['n'])
            t = request.args['t']
            return str(db.execute(f"select * from {t} where id={n}").fetchall())  # QUI
        """),
    "int() su un pezzo del comando, l'altro no": ("shell", """
        @app.get('/x')
        def x():
            n = int(request.args['n'])
            return subprocess.check_output('ping -c %d %s' % (n, request.args['h']), shell=True)  # QUI
        """),
    "int() che fallisce e lascia il testo": ("sql", """
        @app.get('/x')
        def x():
            n = request.args['n']
            try:
                n = int(n)
            except ValueError:
                pass
            return str(db.execute('select * from t where id=%s' % n).fetchall())  # QUI
        """),
    "html.escape in una query": ("sql", """
        @app.get('/x')
        def x():
            n = html.escape(request.args['n'])
            return str(db.execute("select * from t where n='%s'" % n).fetchall())  # QUI
        """),
    "basename in un comando": ("shell", """
        @app.get('/x')
        def x():
            n = os.path.basename(request.args['n'])
            return subprocess.check_output('cat dati/' + n, shell=True)  # QUI
        """),
    "basename non ferma .. per una cartella": ("path", """
        import shutil
        @app.get('/x')
        def x():
            shutil.rmtree(os.path.join(BASE, os.path.basename(request.args['n'])))  # QUI
            return 'ok'
        """),
    "basename seguito da un altro pezzo": ("path", """
        @app.get('/x')
        def x():
            return open(os.path.join(BASE, os.path.basename(request.args['n']), 'note.txt')).read()  # QUI
        """),
    "shlex.quote dentro altre virgolette": ("shell", """
        @app.get('/x')
        def x():
            os.system(f"echo '{shlex.quote(request.args['n'])}'")  # QUI
            return 'ok'
        """),
    "shlex.quote dopo bash -c": ("shell", """
        @app.get('/x')
        def x():
            os.system('bash -c ' + shlex.quote(request.args['n']))  # QUI
            return 'ok'
        """),
    "shlex.quote sul nome del programma": ("shell", """
        @app.get('/x')
        def x():
            os.system(shlex.quote(request.args['n']) + ' --version')  # QUI
            return 'ok'
        """),
    "html.escape dentro uno script": ("html", """
        @app.get('/x')
        def x():
            return '<script>var n = ' + html.escape(request.args['n']) + ';</script>'  # QUI
        """),
    "html.escape in un attributo senza virgolette": ("html", """
        @app.get('/x')
        def x():
            return '<img alt=' + html.escape(request.args['n']) + '>'  # QUI
        """),
    "html.escape in un href": ("html", """
        @app.get('/x')
        def x():
            return '<a href="' + html.escape(request.args['u']) + '">vai</a>'  # QUI
        """),
    "html.escape senza virgolette in un attributo": ("html", """
        @app.get('/x')
        def x():
            return '<p title="' + html.escape(request.args['n'], quote=False) + '">x</p>'  # QUI
        """),
    "escape di un solo pezzo della pagina": ("html", """
        @app.get('/x')
        def x():
            return '<h1>' + html.escape(request.args['a']) + '</h1>' + request.args['b'] + '<hr>'  # QUI
        """),
    "script tolto con replace": ("html", """
        @app.get('/x')
        def x():
            return '<h1>' + request.args['n'].replace('<script>', '') + '</h1>'  # QUI
        """),
    "espressione regolare non ancorata": ("sql", """
        @app.get('/x')
        def x():
            t = request.args['t']
            if not re.match(r'[a-z]+', t):
                abort(400)
            return str(db.execute('select * from ' + t).fetchall())  # QUI
        """),
    "espressione regolare su piu' righe": ("shell", """
        @app.get('/x')
        def x():
            h = request.args['h']
            if not re.match(r'^[a-z.]+$', h, re.MULTILINE):
                abort(400)
            return subprocess.check_output('ping ' + h, shell=True)  # QUI
        """),
    "espressione regolare che accetta tutto": ("shell", """
        @app.get('/x')
        def x():
            h = request.args['h']
            if not re.fullmatch(r'.+', h):
                abort(400)
            return subprocess.check_output('ping ' + h, shell=True)  # QUI
        """),
    "elenco che si puo' allungare": ("sql", """
        COLONNE = ['nome', 'data']
        @app.post('/colonne')
        def aggiungi():
            COLONNE.append(request.form['c'])
            return 'ok'
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in COLONNE:
                abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "elenco che arriva dalla richiesta": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in request.args.getlist('ammessi'):
                abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "cartella di base scelta dalla richiesta": ("path", """
        @app.get('/x')
        def x():
            base = request.args['base']
            p = os.path.realpath(os.path.join(base, request.args['n']))
            if not p.startswith(base + os.sep):
                abort(403)
            return open(p).read()  # QUI
        """),
    "indirizzo che comincia col nome del sito": ("url", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not u.startswith('https://api.example.com'):
                abort(400)
            return requests.get(u, timeout=5).text  # QUI
        """),
    "sito cercato dentro l'indirizzo": ("url", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if 'example.com' not in u:
                abort(400)
            return requests.get(u, timeout=5).text  # QUI
        """),
    "sito controllato con endswith senza punto": ("url", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not urlparse(u).hostname.endswith('example.com'):
                abort(400)
            return requests.get(u, timeout=5).text  # QUI
        """),
    "nome del sito allungabile": ("url", """
        @app.get('/x')
        def x():
            return requests.get('https://api.example.com' + request.args['p'], timeout=5).text  # QUI
        """),
    "redirect con una sola barra": ("redirect", """
        @app.get('/x')
        def x():
            v = request.args['v']
            if not v.startswith('/'):
                abort(400)
            return redirect(v)  # QUI
        """),
    "funzione di controllo che non ferma niente": ("sql", """
        def controlla(o):
            return o in ('nome', 'data')
        @app.get('/x')
        def x():
            o = request.args['o']
            controlla(o)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "funzione di controllo che dice sempre di si'": ("sql", """
        def valido(o):
            if o not in ('nome', 'data'):
                print('strano')
            return True
        @app.get('/x')
        def x():
            o = request.args['o']
            if not valido(o):
                abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "funzione di pulizia che per un caso non pulisce": ("sql", """
        def pulisci(o, libero=False):
            if libero:
                return o
            return o if o in ('nome', 'data') else 'nome'
        @app.get('/x')
        def x():
            o = pulisci(request.args['o'], 'libero' in request.args)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "aiutante chiamato anche con un dato libero": ("sql", """
        def leggi(o):
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        @app.get('/x')
        def x():
            o = request.args['o']
            if o not in ('nome', 'data'):
                abort(400)
            return str(leggi(o))
        @app.get('/y')
        def y():
            return str(leggi(request.args['o']))
        """),
    "decoratore che controlla un altro parametro": ("sql", """
        from functools import wraps
        def ammesso(f):
            @wraps(f)
            def dentro(*a, **k):
                if request.args['verso'] not in ('asc', 'desc'):
                    abort(400)
                return f(*a, **k)
            return dentro
        @app.get('/x')
        @ammesso
        def x():
            return str(db.execute('select * from t order by ' + request.args['o']).fetchall())  # QUI
        """),
    "decoratore che controlla ma prosegue": ("sql", """
        from functools import wraps
        def ammesso(f):
            @wraps(f)
            def dentro(*a, **k):
                if request.args['o'] not in ('nome', 'data'):
                    print('strano')
                return f(*a, **k)
            return dentro
        @app.get('/x')
        @ammesso
        def x():
            return str(db.execute('select * from t order by ' + request.args['o']).fetchall())  # QUI
        """),
    "assert, che con python -O sparisce": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            assert o in ('nome', 'data')
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "annotazione di tipo senza nessun controllo": ("sql", """
        def leggi(n: int):
            return db.execute(f'select * from t where id={n}').fetchall()  # QUI
        @app.get('/x')
        def x():
            return str(leggi(request.args['n']))
        """),
    "errore ignorato attorno al controllo": ("sql", """
        def controlla(o):
            if o not in ('nome', 'data'):
                raise ValueError(o)
        @app.get('/x')
        def x():
            o = request.args['o']
            try:
                controlla(o)
            except ValueError:
                pass
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "due operazioni sulla riga, una sola a posto": ("sql", """
        @app.get('/x')
        def x():
            n = int(request.args['n'])
            t = request.args['t']
            a = db.execute(f'select * from t where id={n}'); b = db.execute(f'select * from {t} where id=1')  # QUI
            return str((a, b))
        """),
    "apostrofi raddoppiati a mano": ("sql", """
        @app.get('/x')
        def x():
            n = request.args['n'].replace("'", "''")
            return str(db.execute("select * from t where n='%s'" % n).fetchall())  # QUI
        """),
    "controllo su un ciclo, uso di un altro elemento": ("sql", """
        @app.get('/x')
        def x():
            prima = 'nome'
            for c in request.args.getlist('c'):
                if c not in ('nome', 'data'):
                    prima = c
            return str(db.execute('select * from t order by ' + prima).fetchall())  # QUI
        """),
    "controllata la prima parte, usata la seconda": ("sql", """
        @app.get('/x')
        def x():
            parti = request.args['o'].split('=')
            if parti[0] not in ('nome', 'data'):
                abort(400)
            return str(db.execute('select * from t order by ' + parti[1]).fetchall())  # QUI
        """),
    "chiavi controllate, valori no": ("sql", """
        @app.get('/x')
        def x():
            scelte = {}
            for voce in request.args.getlist('v'):
                parti = voce.split('=')
                if parti[0] in ('tabella', 'ordine'):
                    scelte[parti[0]] = parti[1]
            scelte.setdefault('tabella', 't')
            return str(db.execute('select * from ' + scelte['tabella']).fetchall())  # QUI
        """),
    "controllato cio' che la funzione restituisce, usato l'originale": ("sql", """
        def ripulisci(n):
            return n if n.isalnum() else 'nome'
        @app.get('/x')
        def x():
            o = request.args['o']
            if ripulisci(o) not in ('nome', 'data'):
                abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "costante di classe che una sottoclasse cambia": ("sql", """
        class Vista:
            tabella = 'clienti'
            def leggi(self):
                return db.execute('select * from ' + self.tabella).fetchall()  # QUI
        class Altra(Vista):
            tabella = os.environ['TABELLA']
        """),
    "campi messi con setattr": ("sql", """
        class Vista:
            tabella = 'clienti'
            def __init__(self, **altro):
                for k, v in altro.items():
                    setattr(self, k, v)
            def leggi(self):
                return db.execute('select * from ' + self.tabella).fetchall()  # QUI
        """),
    "una funzione interna cambia la variabile dopo il controllo": ("sql", """
        @app.get('/x')
        def x():
            o = request.args['o']
            def ricarica():
                nonlocal o
                o = request.args['altro']
            if o not in ('nome', 'data'):
                abort(400)
            ricarica()
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "elenco allungato da una funzione interna": ("sql", """
        @app.get('/x')
        def x():
            ok = ['nome', 'data']
            def aggiungi():
                ok.append(request.args['altro'])
            aggiungi()
            o = request.args['o']
            if o not in ok:
                abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "controllo asincrono senza await": ("sql", """
        async def controlla(o):
            if o not in ('nome', 'data'):
                raise ValueError(o)
        @app.get('/x')
        async def x():
            o = request.args['o']
            controlla(o)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "risposta asincrona senza await": ("sql", """
        async def ammesso(o):
            return o in ('nome', 'data')
        @app.get('/x')
        async def x():
            o = request.args['o']
            if not ammesso(o):
                abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "tolto solo ../": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n'].replace('../', '').replace('\\\\', '')
            return open(BASE + '/' + n).read()  # QUI
        """),
    "controllato .. e poi tolto un carattere in mezzo": ("path", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if '..' in n or '/' in n or '\\\\' in n:
                abort(400)
            n = n.replace('~', '')
            return open(BASE + '/' + n + '/profilo').read()  # QUI
        """),
    "tolta solo la parentesi che chiude": ("html", """
        @app.get('/x')
        def x():
            return '<p>' + request.args['n'].replace('>', '&gt;') + '</p>'  # QUI
        """),
    "senza < ma dentro un attributo": ("html", """
        @app.get('/x')
        def x():
            return '<p title="' + request.args['n'].replace('<', '&lt;') + '">x</p>'  # QUI
        """),
    "vietato solo l'inizio": ("sql", """
        @app.get('/x')
        def x():
            t = request.args['t']
            if re.match(r'[^a-z_]', t):
                abort(400)
            return str(db.execute('select * from ' + t).fetchall())  # QUI
        """),
    "lettera per lettera, ma con any": ("sql", """
        @app.get('/x')
        def x():
            t = request.args['t']
            if not any(c.isalnum() for c in t):
                abort(400)
            return str(db.execute('select * from ' + t).fetchall())  # QUI
        """),
}


NON_BASTA |= {
    "RawSQL col dato nel testo": ("sql", """
        from django.db.models.expressions import RawSQL
        def f(righe):
            return righe.annotate(eta=RawSQL("SELECT %s" % request.args['v'], ()))  # QUI
        """),
    "yaml con una classe che costruisce oggetti": ("code", """
        import yaml
        class SafeLoader(yaml.Loader):
            pass
        @app.get('/x')
        def x():
            return str(yaml.load(request.args['v'], Loader=SafeLoader))  # QUI
        """),
    "archivio creato con una cartella della richiesta": ("path", ARCHIVIO + """
        def crea_app(cartella):
            app = Flask(__name__)
            @app.get('/x')
            def x():
                p = Archivio(request.args['d']).trova(request.args['n'])
                if p is None:
                    abort(404)
                return open(p).read()  # QUI
            return app
        """),
    "un archivio solo e' della richiesta": ("path", ARCHIVIO + """
        def crea_app(cartella):
            app = Flask(__name__)
            archivio = Archivio(cartella)
            altro = Archivio(input())
            @app.get('/x')
            def x():
                p = archivio.trova(request.args['n'])
                if p is None:
                    abort(404)
                return open(p).read()  # QUI
            return app
        """),
    "cartella passata da chi non crea il server": ("path", ARCHIVIO + """
        def leggi(cartella, nome):
            p = Archivio(cartella).trova(nome)
            if p is None:
                abort(404)
            return open(p).read()  # QUI
        """),
    "archivio che non controlla": ("path", """
        def crea_app(cartella):
            app = Flask(__name__)
            @app.get('/x')
            def x():
                return open(os.path.join(cartella, request.args['n'])).read()  # QUI
            return app
        """),
}


@pytest.mark.parametrize("nome", NON_BASTA)
def test_un_controllo_che_non_basta_non_prova_niente(nome):
    tipo, codice = NON_BASTA[nome]
    assert motivo(tipo, codice) is None


# ------------------------------------------------------------------ i controlli che bastano
BASTA = {
    "RawSQL con i parametri": ("sql", "scritto tutto nel codice", """
        from django.db.models.expressions import RawSQL
        def f(righe):
            return righe.annotate(eta=RawSQL("SELECT %s", (request.args['v'],)))  # QUI
        """),
    "yaml con una classe che legge dati": ("code", "solo dati semplici", """
        import yaml
        class Orari(yaml.SafeLoader):
            pass
        @app.get('/x')
        def x():
            return str(yaml.load(request.args['v'], Loader=Orari))  # QUI
        """),
    "archivio nato con il server": ("path", "resti dentro la cartella", ARCHIVIO + """
        def crea_app(cartella):
            app = Flask(__name__)
            archivio = Archivio(cartella)
            @app.get('/x')
            def x():
                p = archivio.trova(request.args['n'])
                if p is None:
                    abort(404)
                return open(p).read()  # QUI
            return app
        """),
    "cartella scelta da chi avvia il server": ("path", "resti dentro la cartella", """
        def crea_app(cartella):
            app = Flask(__name__)
            base = Path(cartella).resolve()
            @app.get('/x')
            def x():
                p = (base / request.args['n']).resolve()
                if not p.is_relative_to(base):
                    abort(404)
                return open(p).read()  # QUI
            return app
        """),
    "sito controllato e indirizzo della richiesta": ("redirect", "controllato", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.scheme != 'https' or p.hostname not in SITI:
                abort(400)
            x = request.args['u']
            return redirect(x)  # QUI
        """),
    "percorso dopo il sito controllato": ("url", "indirizzo", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            x = f'https://{p.hostname}{p.path}'
            return requests.get(x, timeout=5).text  # QUI
        """),
    "percorso dopo il sito in una variabile": ("url", "indirizzo", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            sito = p.hostname
            if sito not in SITI:
                abort(400)
            x = f'https://{sito}{p.path}'
            return requests.get(x, timeout=5).text  # QUI
        """),
    "ricomposto con il sito controllato": ("url", "indirizzo", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            x = urlunsplit(('https', p.hostname, p.path, p.query, ''))
            return requests.get(x, timeout=5).text  # QUI
        """),
    "ricomposto con un sito del codice": ("url", "indirizzo", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            x = urlunsplit(('https', 'a.example.com', p.path, p.query, ''))
            return requests.get(x, timeout=5).text  # QUI
        """),
    "ricomposto per un redirect": ("redirect", "destinazione", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            if p.hostname not in SITI:
                abort(400)
            x = urlunsplit(('https', p.hostname, p.path, p.query, ''))
            return redirect(x)  # QUI
        """),
    "barra e percorso dopo il sito": ("url", "indirizzo", """
        import requests
        from urllib.parse import urlsplit, urlparse, urlunsplit, urljoin
        SITI = {'a.example.com', 'b.example.com'}
        @app.get('/x')
        def x():
            p = urlsplit(request.args['u'])
            x = 'https://a.example.com/' + p.path
            return requests.get(x, timeout=5).text  # QUI
        """),
    "classe con i siti": ("redirect", "destinazione", """
        from urllib.parse import urlsplit, urlunsplit
        class Meta:
            def __init__(self, siti, riserva):
                self.siti = frozenset(siti)
                self.riserva = riserva
            def scegli(self, x):
                p = urlsplit(x)
                if p.scheme != 'https' or p.hostname not in self.siti:
                    return self.riserva
                return urlunsplit(('https', p.hostname, p.path, p.query, ''))
        meta = Meta(siti=['a.example.com', 'b.example.com'], riserva='https://a.example.com/')
        @app.get('/x')
        def x():
            return redirect(meta.scegli(request.args.get('u', '')))  # QUI
        """),
    "cartella con riserva": ("path", "controllato", """
        @app.get('/x')
        def x():
            n = request.args.get('n') or 'indice'
            p = os.path.realpath(os.path.join('/srv/dati', n))
            if not p.startswith('/srv/dati' + os.sep):
                abort(400)
            return open(p).read()  # QUI
        """),
    "cartella con riserva e pathlib": ("path", "controllato", """
        @app.get('/x')
        def x():
            from pathlib import Path
            BASE = Path('/srv/dati')
            p = (BASE / request.args.get('n', 'indice')).resolve()
            if not p.is_relative_to(BASE):
                abort(400)
            return p.read_text()  # QUI
        """),
    "ambiente con autoescape": ("ambiente", "autoescape", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'), autoescape=True)  # QUI
        """),
    "ambiente con select_autoescape": ("ambiente", "autoescape", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'), autoescape=select_autoescape(['html']))  # QUI
        """),
    "pagina di un ambiente protetto": ("ambiente", "autoescape", """
        import jinja2
        from jinja2 import DictLoader, Environment, FileSystemLoader, Template, select_autoescape
        from markupsafe import Markup
        env = Environment(loader=FileSystemLoader('t'), autoescape=True)

        @app.get('/x')
        def x():
            return env.get_template('a.html').render(n=request.args['n'])  # QUI
        """),
    "risposta di solo testo": ("html", "risposta", """
        from django.http import HttpResponse, HttpResponseBadRequest
        def vista(request):
            return HttpResponse('ciao ' + request.GET['q'], content_type='text/plain; charset=utf-8')  # QUI
        """),
    "risposta di errore con l'escape": ("html", "html.escape", """
        from django.http import HttpResponse, HttpResponseBadRequest
        def vista(request):
            return HttpResponseBadRequest('no: ' + html.escape(request.GET['q']))  # QUI
        """),
    "firma di tutto il corpo": ("code", "hmac.compare_digest", """
        import hmac, pickle
        K = os.environ['K'].encode()
        @app.get('/x')
        def x():
            dati = request.get_data()
            if not hmac.compare_digest(hmac.new(K, dati, 'sha256').hexdigest(), request.headers['X']):
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "django Template": ("html", "variabile", """
        from django.http import HttpResponse
        from django.template import Context, Template
        PAGINA = Template('<title>Cerca</title><input name="q" value="{{ q }}"><p>{{ q }}</p>{% for v in voci %}<li>{{ v }}</li>{% endfor %}')
        def vista(request):
            q = request.GET.get('q', '')
            return HttpResponse(PAGINA.render(Context({'q': q, 'voci': [q]})))  # QUI
        """),
    "jinja2 con autoescape": ("html", "variabile", """
        from jinja2 import Environment, Template, select_autoescape
        from markupsafe import Markup
        T = Environment(autoescape=True).from_string('<p>{{ q }}</p>')
        @app.get('/x')
        def x():
            return make_response(T.render(q=request.args['q']))  # QUI
        """),
    "jinja2 con select_autoescape": ("html", "variabile", """
        from jinja2 import Environment, Template, select_autoescape
        from markupsafe import Markup
        AMB = Environment(autoescape=select_autoescape(default_for_string=True))
        T = AMB.from_string('<p>{{ q }}</p>')
        @app.get('/x')
        def x():
            return make_response(T.render(q=request.args['q']))  # QUI
        """),
    "pickle firmato": ("code", "hmac.compare_digest", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            corpo, firma = request.cookies['c'].split('.', 1)
            dati = base64.b64decode(corpo)
            if not hmac.compare_digest(hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest(), firma):
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "pickle firmato in una funzione": ("code", "hmac.compare_digest", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()
        def leggi(valore):
            corpo, firma = valore.split('.', 1)
            dati = base64.urlsafe_b64decode(corpo)
            attesa = hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(attesa, firma):
                return None
            return dati

        @app.get('/x')
        def x():
            dati = leggi(request.cookies['c'])
            if dati is None:
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "pickle firmato sul testo": ("code", "hmac.compare_digest", """
        import base64, hashlib, hmac, pickle
        CHIAVE = os.environ['CHIAVE'].encode()

        @app.get('/x')
        def x():
            corpo = request.cookies['c']
            if not hmac.compare_digest(hmac.new(CHIAVE, corpo.encode(), 'sha256').hexdigest(), request.cookies['f']):
                abort(403)
            return str(pickle.loads(base64.b64decode(corpo)))  # QUI
        """),
    "itsdangerous": ("code", "controllata", """
        import pickle
        from itsdangerous import BadSignature, Signer
        F = Signer(os.environ['CHIAVE'])
        @app.get('/x')
        def x():
            try:
                dati = F.unsign(request.cookies['c'])
            except BadSignature:
                abort(403)
            return str(pickle.loads(dati))  # QUI
        """),
    "aiutante si' o no con riserva": ("sql", "controllato", """
        def valida(v):
            return v in ('nome', 'data')
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            if not valida(o):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "aiutante che si ferma con riserva": ("sql", "controllato", """
        def valida(v):
            if v not in ('nome', 'data'):
                abort(400)
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            valida(o)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "aiutante che solleva, con due scelte": ("path", "controllato", """
        def controlla(v, tipi=('a',)):
            if not re.fullmatch(r'[a-z0-9_]+', v):
                raise ValueError(v)
        @app.get('/x')
        def x():
            n = request.args.get('n') or 'indice'
            controlla(v=n)
            return open('/srv/' + n + '.txt').read()  # QUI
        """),
    "redirect con modello interno": ("redirect", "controllato", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.fullmatch(r'/(?:[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*)?', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "redirect con modello compilato e riserva": ("redirect", "controllato", """
        INTERNO = re.compile(r'^/[a-z][a-z0-9/_-]*$')
        @app.get('/x')
        def x():
            u = request.args.get('u', '/')
            if INTERNO.match(u) is None:
                u = '/'
            return redirect(u)  # QUI
        """),
    "redirect con match che comincia": ("redirect", "controllato", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if not re.match(r'/[a-z]', u):
                abort(400)
            return redirect(u)  # QUI
        """),
    "django url_has_allowed_host_and_scheme": ("redirect", "url_has_allowed_host_and_scheme", """
        from django.shortcuts import redirect as vai
        from django.utils.http import url_has_allowed_host_and_scheme
        def vista(request):
            u = request.GET.get('n', '')
            if not url_has_allowed_host_and_scheme(u, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
                u = '/'
            return vai(u)  # QUI
        """),
    "django in un aiutante": ("redirect", "url_has_allowed_host_and_scheme", """
        from django.shortcuts import redirect as vai
        from django.utils.http import url_has_allowed_host_and_scheme
        def locale(request, valore):
            return url_has_allowed_host_and_scheme(url=valore, allowed_hosts={request.get_host()})
        def vista(request):
            u = request.GET.get('n', '')
            if not locale(request, u):
                u = '/'
            return vai(u)  # QUI
        """),
    "gruppi di un modello": ("sql", "espressione", r"""
        @app.get('/x')
        def x():
            m = re.fullmatch(r'(20\d\d)_(\d\d)', request.args['p'])
            if m is None:
                abort(400)
            return db.execute('select * from t_' + m.group(1) + '_' + m[2]).fetchall()  # QUI
        """),
    "gruppo in un aiutante con esito": ("sql", "espressione", """
        P = re.compile(r'(20[0-9]{2})_(0[1-9]|1[0-2])')
        def tabella(v):
            m = P.fullmatch(v)
            if m is None:
                return False, 'periodo non valido'
            return True, 'letture_' + m.group(1) + '_' + m.group(2)
        @app.get('/x')
        def x():
            ok, t = tabella(request.args['p'])
            if not ok:
                abort(400)
            return db.execute('select * from ' + t).fetchall()  # QUI
        """),
    "groups e groupdict": ("sql", "espressione", r"""
        @app.get('/x')
        def x():
            m = re.search(r'(?P<a>\d+)-(?P<b>[a-z]+)', request.args['p'])
            a, b = m.groups()
            return db.execute('select * from ' + b + ' where id = ' + a + ' and x = ' + m.groupdict()['a']).fetchall()  # QUI
        """),
    "finditer": ("sql", "espressione", r"""
        @app.get('/x')
        def x():
            ids = [m.group(1) for m in re.finditer(r'id=(\d+)', request.args['p'])]
            return db.execute('select * from t where id in (' + ','.join(ids) + ')').fetchall()  # QUI
        """),
    "next da un elenco": ("sql", "scritto", """
        @app.get('/x')
        def x():
            o = next((c for c in ('nome', 'data') if c == request.args['o']), 'nome')
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "g messo da un decoratore": ("sql", "passare", """
        from functools import wraps
        from flask import g
        def anno(vista):
            @wraps(vista)
            def dentro(*a, **k):
                g.anno = int(request.args['anno'])
                return vista(*a, **k)
            return dentro
        @app.get('/x')
        @anno
        def f():
            return db.execute(f'select * from t where anno = {g.anno}').fetchall()  # QUI
        """),
    "testo a pezzi": ("html", "markupsafe.escape", """
        @app.get('/x')
        def x():
            n = request.args['n']
            pagina = ('<p>ciao</p>'
                      f'<p>{markupsafe.escape(n)}</p>'
                      '<p>fine</p>')  # QUI
            return make_response(pagina)
        """),
    "decoratore sotto la rotta": ("sql", "controllato", """
        def solo(f):
            @functools.wraps(f)
            def dentro(*a, **k):
                if request.args['o'] not in ('n', 'd'):
                    abort(400)
                return f(*a, **k)
            return dentro
        @app.get('/x')
        @solo
        def x():
            o = request.args['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "ciclo con le chiavi": ("sql", "controllato", """
        @app.get('/x')
        def x():
            parti = []
            for k in request.args:
                if k not in ('n', 'd'):
                    continue
                parti.append(k + ' = ?')
            return db.execute('select * from t where ' + ' and '.join(parti), list(request.args.values())).fetchall()  # QUI
        """),
    "format_html": ("html", "django.utils.html.format_html", """
        @app.get('/x')
        def x():
            return HttpResponse(format_html('<p>{}</p>', request.args['n']))  # QUI
        """),
    "Markup.format": ("html", "Markup.format", """
        @app.get('/x')
        def x():
            return make_response(markupsafe.Markup('<p>{}</p>').format(request.args['n']))  # QUI
        """),
    "modello fisso": ("modello", "variabile", """
        @app.get('/x')
        def x():
            return render_template_string('<p>{{ n }}</p>', n=request.args['n'])  # QUI
        """),
    "walrus": ("sql", "controllato", """
        @app.get('/x')
        def x():
            if (o := request.args['o']) not in ('n', 'd'):
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "errore proprio con errorhandler": ("sql", "controllato", """
        class NonValido(Exception):
            pass
        def colonna(v):
            if v not in ('n', 'd'):
                raise NonValido(v)
            return v
        @app.get('/x')
        def x():
            o = colonna(request.args['o'])
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "in and in": ("sql", "controllato", """
        @app.get('/x')
        def x():
            o, p = request.args['o'], request.args['p']
            if not (o in ('n', 'd') and p in ('asc', 'desc')):
                abort(400)
            return db.execute(f'select * from t order by {o} {p}').fetchall()  # QUI
        """),
    "oppure rifiuta": ("sql", "controllato", """
        @app.get('/x')
        def x():
            o, p = request.args['o'], request.args['p']
            if o not in ('n', 'd') or p not in ('asc', 'desc'):
                return 'no', 400
            return db.execute(f'select * from t order by {o} {p}').fetchall()  # QUI
        """),
    "direzione scelta": ("sql", "scritto", """
        @app.get('/x')
        def x():
            o = 'desc' if request.args.get('giu') else 'asc'
            return db.execute('select * from t order by nome ' + o).fetchall()  # QUI
        """),
    "isdigit": ("sql", "controllato", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if not o.isdigit():
                abort(400)
            return db.execute('select * from t where id = ' + o).fetchall()  # QUI
        """),
    "isidentifier": ("sql", "isidentifier", """
        @app.get('/x')
        def x():
            o = request.args['o']
            if not o.isidentifier():
                abort(400)
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "next su elenco": ("sql", "scritto", """
        @app.get('/x')
        def x():
            o = next((c for c in ('nome', 'data') if c == request.args['o']), 'nome')
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "split e controllo di tutti": ("sql", "controllati", """
        @app.get('/x')
        def x():
            scelte = request.args['o'].split(',')
            if not set(scelte) <= {'nome', 'data'}:
                abort(400)
            return db.execute('select * from t order by ' + ', '.join(scelte)).fetchall()  # QUI
        """),
    "set.issubset": ("sql", "controllati", """
        @app.get('/x')
        def x():
            scelte = request.args.getlist('o')
            if not {'nome', 'data'}.issuperset(scelte):
                abort(400)
            return db.execute('select * from t order by ' + ', '.join(scelte)).fetchall()  # QUI
        """),
    "any fuori elenco": ("sql", "controllato", """
        @app.get('/x')
        def x():
            scelte = request.args.getlist('o')
            if any(c not in ('nome', 'data') for c in scelte):
                abort(400)
            return db.execute('select * from t order by ' + ', '.join(scelte)).fetchall()  # QUI
        """),
    "indice in una lista": ("sql", "colonne", """
        @app.get('/x')
        def x():
            colonne = ['nome', 'data']
            return db.execute('select * from t order by ' + colonne[int(request.args['o'])]).fetchall()  # QUI
        """),
    "estensione e secure_filename": ("path", "werkzeug.utils.secure_filename", """
        @app.get('/x')
        def x():
            f = request.files['f']
            n = secure_filename(f.filename)
            if not n:
                abort(400)
            f.save(os.path.join(BASE, n))  # QUI
            return ''
        """),
    "safe_join": ("path", "werkzeug.utils.safe_join", """
        @app.get('/x')
        def x():
            return open(safe_join(BASE, request.args['n'])).read()  # QUI
        """),
    "glob dei file": ("path", "cartella", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if n not in os.listdir(BASE):
                abort(404)
            return open(os.path.join(BASE, n)).read()  # QUI
        """),
    "id composto": ("path", "passare", """
        @app.get('/x')
        def x():
            return open(os.path.join(BASE, '%d.json' % int(request.args['n']))).read()  # QUI
        """),
    "quote nel percorso dell'indirizzo": ("url", "indirizzo", """
        @app.get('/x')
        def x():
            return requests.get('https://example.com/u/' + quote(request.args['n'], safe='')).text  # QUI
        """),
    "parametri a parte": ("url", "indirizzo", """
        @app.get('/x')
        def x():
            return requests.get('https://example.com/u', params={'n': request.args['n']}).text  # QUI
        """),
    "shlex.join": ("shell", "shlex.join", """
        @app.get('/x')
        def x():
            return os.popen(shlex.join(['ls', request.args['n']])).read()  # QUI
        """),
    "fabbrica di controlli": ("sql", "elenco", """
        def in_elenco(elenco):
            def ok(x):
                return x in elenco
            return ok
        colonna = in_elenco(('nome', 'data'))
        @app.get('/x')
        def x():
            if not colonna(request.args['o']):
                abort(400)
            return db.execute('select * from t order by ' + request.args['o']).fetchall()  # QUI
        """),
    "uguale alla cartella o dentro la cartella": ("path", "BASE", """
        @app.get('/x')
        def x():
            p = os.path.realpath(os.path.join(BASE, request.args['n']))
            if p != BASE and not p.startswith(BASE + os.sep):
                abort(403)
            return open(p).read()  # QUI
        """),
    "controllo asincrono con await": ("sql", "elenco fisso", """
        COLONNE = ('nome', 'data')
        async def controlla(o):
            if o not in COLONNE:
                raise ValueError(o)
        @app.get('/x')
        async def x():
            o = request.args['o']
            await controlla(o)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "vietati i caratteri strani": ("sql", "[^a-z_]", """
        @app.get('/x')
        def x():
            t = request.args['t']
            if re.search(r'[^a-z_]', t):
                abort(400)
            return str(db.execute('select * from ' + t).fetchall())  # QUI
        """),
    "vietati barre e due punti": ("path", r"\.\.|/", r"""
        @app.get('/x')
        def x():
            n = request.args['n']
            if re.search(r'\.\.|/|\\', n):
                abort(400)
            return open(BASE + '/' + n).read()  # QUI
        """),
    "escape scritto a mano": ("html", "replace", """
        def pulito(t):
            return t.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        @app.get('/x')
        def x():
            return '<p>' + pulito(request.args['n']) + '</p>'  # QUI
        """),
    "barre sostituite": ("path", "replace", """
        @app.get('/x')
        def x():
            n = request.args['n'].replace('/', '_').replace('\\\\', '_')
            return open(BASE + '/' + n).read()  # QUI
        """),
    "int": ("sql", "int()", """
        @app.get('/x')
        def x():
            n = int(request.args['n'])
            return str(db.execute('select * from t where id=%d' % n).fetchall())  # QUI
        """),
    "int con except che si ferma": ("sql", "int()", """
        @app.get('/x')
        def x():
            try:
                n = int(request.args['n'])
            except ValueError:
                abort(400)
            return str(db.execute(f'select * from t where id={n}').fetchall())  # QUI
        """),
    "formato numerico": ("sql", "«d»", """
        @app.get('/x')
        def x():
            return str(db.execute('select * from t where id={:d}'.format(request.args['n'])).fetchall())  # QUI
        """),
    "elenco scritto nel codice": ("sql", "COLONNE", """
        COLONNE = ('nome', 'data')
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            if o not in COLONNE:
                abort(400)
            return str(db.execute(f'select * from t order by {o}').fetchall())  # QUI
        """),
    "elenco e valore di riserva": ("sql", "elenco fisso", """
        @app.get('/x')
        def x():
            o = request.args.get('o', 'nome')
            if o not in ('nome', 'data'):
                o = 'nome'
            return str(db.execute('select * from t order by {}'.format(o)).fetchall())  # QUI
        """),
    "due pezzi, tutti e due controllati": ("sql", "elenco fisso", """
        @app.get('/x')
        def x():
            o = request.args['o'] if request.args['o'] in ('nome', 'data') else 'nome'
            verso = 'desc' if request.args.get('giu') else 'asc'
            return str(db.execute('select * from t order by ' + o + ' ' + verso).fetchall())  # QUI
        """),
    "dizionario fisso": ("sql", "ORDINI", """
        ORDINI = {'n': 'nome', 'd': 'data desc'}
        @app.get('/x')
        def x():
            o = ORDINI.get(request.args.get('o'), 'nome')
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "segnaposto, i valori a parte": ("sql", "scritto tutto nel codice", """
        @app.get('/x')
        def x():
            ids = request.args.getlist('id')
            segni = ','.join('?' * len(ids))
            return str(db.execute(f'select * from t where id in ({segni})', ids).fetchall())  # QUI
        """),
    "condizioni composte da testo del codice": ("sql", "scritto tutto nel codice", """
        @app.get('/x')
        def x():
            dove, valori = ['1=1'], []
            if request.args.get('nome'):
                dove.append('nome = ?')
                valori.append(request.args['nome'])
            if request.args.get('eta'):
                dove.append('eta > ?')
                valori.append(request.args['eta'])
            return str(db.execute('select * from t where ' + ' and '.join(dove), valori).fetchall())  # QUI
        """),
    "colonne filtrate sull'elenco": ("sql", "elenco fisso", """
        CAMPI = {'nome', 'eta', 'data'}
        @app.get('/x')
        def x():
            campi = [c for c in request.args.getlist('c') if c in CAMPI]
            return str(db.execute('select ' + ', '.join(campi) + ' from t').fetchall())  # QUI
        """),
    "all() sull'elenco": ("sql", "elenco fisso", """
        CAMPI = {'nome', 'eta', 'data'}
        @app.get('/x')
        def x():
            campi = request.args.getlist('c')
            if not all(c in CAMPI for c in campi):
                abort(400)
            return str(db.execute('select ' + ', '.join(campi) + ' from t').fetchall())  # QUI
        """),
    "espressione regolare intera": ("sql", "espressione regolare", """
        NOME = re.compile(r'[a-z_][a-z0-9_]*')
        @app.get('/x')
        def x():
            t = request.args['t']
            if not NOME.fullmatch(t):
                abort(400)
            return str(db.execute(f'select * from {t}').fetchall())  # QUI
        """),
    "risultato del confronto messo in una variabile": ("shell", "espressione regolare", """
        @app.get('/x')
        def x():
            h = request.args['h']
            m = re.match(r'^[a-z0-9.-]+$', h)
            if m is None:
                abort(400)
            return subprocess.check_output('ping -c 1 ' + h, shell=True)  # QUI
        """),
    "match su valori scritti": ("sql", "valori scritti nel codice", """
        @app.get('/x')
        def x():
            o = request.args['o']
            match o:
                case 'nome' | 'data':
                    pass
                case _:
                    abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "Enum": ("sql", "Ordine", """
        from enum import Enum
        class Ordine(Enum):
            NOME = 'nome'
            DATA = 'data'
        @app.get('/x')
        def x():
            o = Ordine(request.args['o'])
            return str(db.execute('select * from t order by ' + o.value).fetchall())  # QUI
        """),
    "shlex.quote": ("shell", "shlex.quote", """
        @app.get('/x')
        def x():
            return subprocess.check_output('ping -c 1 ' + shlex.quote(request.args['h']), shell=True)  # QUI
        """),
    "lista senza shell": ("shell", "lista, senza shell", """
        @app.get('/x')
        def x():
            return subprocess.check_output(['ping', '-c', '1', request.args['h']])  # QUI
        """),
    "lettera per lettera": ("shell", "lettera per lettera", """
        @app.get('/x')
        def x():
            h = request.args['h']
            if not all(c.isalnum() or c in '.-' for c in h):
                abort(400)
            return subprocess.check_output('ping ' + h, shell=True)  # QUI
        """),
    "lettere tenute con join": ("shell", "restano solo", """
        @app.get('/x')
        def x():
            h = ''.join(c for c in request.args['h'] if c.isalnum() or c in '.-')
            return subprocess.check_output('ping ' + h, shell=True)  # QUI
        """),
    "re.sub che toglie il resto": ("shell", "re.sub", """
        @app.get('/x')
        def x():
            h = re.sub(r'[^A-Za-z0-9.]', '', request.args['h'])
            os.system(f'ping {h}')  # QUI
            return 'ok'
        """),
    "html.escape": ("html", "html.escape", """
        @app.get('/x')
        def x():
            return '<h1>Ciao ' + html.escape(request.args['n']) + '</h1>'  # QUI
        """),
    "html.escape in un attributo tra virgolette": ("html", "html.escape", """
        @app.get('/x')
        def x():
            return f'<input name="n" value="{html.escape(request.args["n"])}">'  # QUI
        """),
    "righe di una tabella con escape": ("html", "html.escape", """
        @app.get('/x')
        def x():
            righe = ''.join(f'<li>{html.escape(v)}</li>' for v in request.args.getlist('v'))
            return '<ul>' + righe + '</ul>'  # QUI
        """),
    "resolve e is_relative_to": ("path", "BASE", """
        RADICE = Path(__file__).parent / 'dati'
        @app.get('/x')
        def x():
            p = (RADICE / request.args['n']).resolve()
            if not p.is_relative_to(RADICE):
                abort(403)
            return p.read_text()  # QUI
        """.replace("RADICE", "BASE_DATI")),
    "startswith col separatore": ("path", "cartella BASE + os.sep", """
        @app.get('/x')
        def x():
            p = os.path.realpath(os.path.join(BASE, request.args['n']))
            if not p.startswith(BASE + os.sep):
                abort(403)
            return open(p).read()  # QUI
        """),
    "commonpath": ("path", "cartella BASE", """
        @app.get('/x')
        def x():
            p = os.path.realpath(os.path.join(BASE, request.args['n']))
            if os.path.commonpath([BASE, p]) != BASE:
                abort(403)
            return open(p).read()  # QUI
        """),
    "relative_to che solleva": ("path", "BASE", """
        @app.get('/x')
        def x():
            p = Path(BASE, request.args['n']).resolve()
            try:
                p.relative_to(BASE)
            except ValueError:
                abort(403)
            return p.read_bytes()  # QUI
        """),
    "basename": ("path", "basename", """
        @app.get('/x')
        def x():
            return open(os.path.join(BASE, os.path.basename(request.args['n']))).read()  # QUI
        """),
    "secure_filename": ("path", "secure_filename", """
        from werkzeug.utils import secure_filename
        @app.post('/x')
        def x():
            f = request.files['f']
            nome = secure_filename(f.filename)
            open(os.path.join(BASE, nome), 'wb').write(f.read())  # QUI
            return 'ok'
        """),
    "uguale al suo secure_filename": ("path", "secure_filename", """
        from werkzeug.utils import secure_filename
        @app.get('/x')
        def x():
            n = request.args['n']
            if n != secure_filename(n):
                abort(400)
            return open(os.path.join(BASE, n)).read()  # QUI
        """),
    "ne' barre ne' due punti": ("path", "rifiutato se contiene", """
        @app.get('/x')
        def x():
            n = request.args['n']
            if '/' in n or '\\\\' in n or '..' in n:
                abort(400)
            return open(os.path.join(BASE, n)).read()  # QUI
        """),
    "sito da un dizionario": ("url", "SITI", """
        SITI = {'meteo': 'https://meteo.example.com/oggi', 'orari': 'https://orari.example.com/'}
        @app.get('/x')
        def x():
            return requests.get(SITI[request.args['s']], timeout=5).text  # QUI
        """),
    "hostname controllato": ("url", "sito dell'indirizzo", """
        @app.get('/x')
        def x():
            u = request.args['u']
            if urlparse(u).hostname not in {'api.example.com', 'www.example.com'}:
                abort(400)
            return requests.get(u, timeout=5).text  # QUI
        """),
    "hostname controllato passando da una variabile": ("url", "sito dell'indirizzo", """
        SITI = frozenset({'api.example.com'})
        @app.get('/x')
        def x():
            u = request.args['u']
            pezzi = urlparse(u)
            if pezzi.scheme != 'https' or pezzi.hostname not in SITI:
                abort(400)
            return requests.get(u, timeout=5).text  # QUI
        """),
    "sito scritto nel codice": ("url", "sito scritto nel codice", """
        @app.get('/x')
        def x():
            return requests.get('https://api.example.com/cerca?q=' + quote(request.args['q']), timeout=5).text  # QUI
        """),
    "redirect a una pagina del sito": ("redirect", "url_for", """
        from flask import url_for
        @app.get('/x')
        def x():
            return redirect(url_for('pagina', n=request.args['n']))  # QUI
        """),
    "redirect da un elenco": ("redirect", "elenco fisso", """
        @app.get('/x')
        def x():
            v = request.args['v']
            if v not in ('/ordini', '/profilo'):
                v = '/'
            return redirect(v)  # QUI
        """),
    "funzione che solleva": ("sql", "elenco fisso", """
        def controlla(o):
            if o not in ('nome', 'data'):
                raise ValueError(o)
        @app.get('/x')
        def x():
            o = request.args['o']
            controlla(o)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "funzione che risponde si' o no": ("sql", "elenco fisso", """
        def valido(o):
            return o in ('nome', 'data')
        @app.get('/x')
        def x():
            o = request.args['o']
            if not valido(o):
                abort(400)
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """),
    "funzione che restituisce il percorso controllato": ("path", "BASE", """
        def percorso(nome):
            p = os.path.realpath(os.path.join(BASE, nome))
            if not p.startswith(BASE + os.sep):
                raise PermissionError(nome)
            return p
        @app.get('/x')
        def x():
            return open(percorso(request.args['n'])).read()  # QUI
        """),
    "funzione che restituisce None se non va bene": ("path", "BASE", """
        def percorso(nome):
            p = os.path.realpath(os.path.join(BASE, nome))
            return p if p.startswith(BASE + os.sep) else None
        @app.get('/x')
        def x():
            p = percorso(request.args['n'])
            if p is None:
                abort(404)
            return open(p).read()  # QUI
        """),
    "aiutante, tutti quelli che lo chiamano controllano": ("sql", "int()", """
        def leggi(n):
            return db.execute(f'select * from t where id={n}').fetchall()  # QUI
        @app.get('/x')
        def x():
            return str(leggi(int(request.args['n'])))
        @app.get('/y')
        def y():
            return str(leggi(7))
        """),
    "decoratore": ("sql", "elenco fisso", """
        from functools import wraps
        def ammesso(f):
            @wraps(f)
            def dentro(*a, **k):
                if request.args.get('o') not in ('nome', 'data'):
                    abort(400)
                return f(*a, **k)
            return dentro
        @app.get('/x')
        @ammesso
        def x():
            return str(db.execute('select * from t order by ' + request.args['o']).fetchall())  # QUI
        """),
    "decoratore con argomenti": ("sql", "elenco fisso", """
        from functools import wraps
        def uno_di(campo, valori):
            def deco(f):
                @wraps(f)
                def dentro(*a, **k):
                    if request.args.get(campo) not in valori:
                        abort(400)
                    return f(*a, **k)
                return dentro
            return deco
        @app.get('/x')
        @uno_di('o', ('nome', 'data'))
        def x():
            return str(db.execute('select * from t order by ' + request.args['o']).fetchall())  # QUI
        """),
    "before_request": ("sql", "elenco fisso", """
        @app.before_request
        def prima():
            if request.args.get('o', 'nome') not in ('nome', 'data'):
                abort(400)
        @app.get('/x')
        def x():
            return str(db.execute('select * from t order by ' + request.args.get('o', 'nome')).fetchall())  # QUI
        """),
    "convertitore della rotta": ("sql", "la rotta accetta", """
        @app.get('/x/<int:n>')
        def x(n):
            return str(db.execute(f'select * from t where id={n}').fetchall())  # QUI
        """),
    "radice messa da __init__": ("path", "self.radice", """
        class Archivio:
            def __init__(self, radice):
                self.radice = Path(radice).resolve()
            def leggi(self, nome):
                p = (self.radice / nome).resolve()
                if not p.is_relative_to(self.radice):
                    raise PermissionError(nome)
                return p.read_text()  # QUI
        archivio = Archivio('/srv/dati')
        @app.get('/x')
        def x():
            return archivio.leggi(request.args['n'])
        """),
}


@pytest.mark.parametrize("nome", BASTA)
def test_un_controllo_che_basta_si_dice_quale(nome):
    tipo, atteso, codice = BASTA[nome]
    trovato = motivo(tipo, codice)
    assert trovato is not None and atteso in trovato


def test_controlli_in_un_altro_file():
    codice = """
        from sicurezza.controlli import colonna_valida, COLONNE
        @app.get('/x')
        def x():
            o = colonna_valida(request.args['o'])
            return str(db.execute('select * from t order by ' + o).fetchall())  # QUI
        """
    controlli = """
        COLONNE = ['nome', 'data']
        def colonna_valida(o):
            if o in COLONNE:
                return o
            return COLONNE[0]
        """
    trovato = motivo("sql", codice, sicurezza__controlli=controlli)
    assert trovato is not None and "sicurezza/controlli.py, riga 4" in trovato
    # un altro file del progetto allunga l'elenco: non e' piu' fisso
    assert motivo("sql", codice, sicurezza__controlli=controlli,
                  altro="from sicurezza import controlli\ndef f(x):\n    controlli.COLONNE.append(x)\n") is None
    # un file che non ha niente a che fare usa gli stessi nomi per altre cose
    assert motivo("sql", codice, sicurezza__controlli=controlli,
                  altro="COLONNE = []\ndef colonna_valida(x):\n    COLONNE.append(x)\ncolonna_valida(input())\n") is not None


FASTAPI = """
import sqlite3
from enum import Enum
from typing import Annotated, Literal
from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
app = FastAPI()
db = sqlite3.connect('x.db')
"""


IN_ORDINE = "select * from t order by "   # a parte: nei testi con {} sembrerebbe una query scritta qui


def fastapi(codice: str):
    testo = FASTAPI + textwrap.dedent(codice)
    riga = next(i for i, r in enumerate(testo.splitlines(), 1) if "# QUI" in r)
    trovato = ProvePython({"app.py": testo}).motivo("app.py", "sql", (riga, None, riga, None))
    return None if trovato is None else str(trovato)


@pytest.mark.parametrize("parametro,sicuro", [
    ("o: Literal['nome', 'data']", True),
    ("o: int", True),
    ("o: Annotated[str, Query(pattern='^[a-z]+$')]", True),
    ("o: str = Query(pattern='^[a-z]+$')", True),
    ("o: str = Depends(ordine)", True),
    ("o: Ordine", True),
    ("o: str", False),
    ("o: str = Query(pattern='[a-z]+')", False),
    ("o: str = Query(max_length=9)", False),
    ("o: str = Depends(passa)", False),
])
def test_parametri_controllati_da_fastapi(parametro, sicuro):
    trovato = fastapi(f"""
        class Ordine(str, Enum):
            nome = 'nome'
            data = 'data'
        def ordine(o: str = 'nome'):
            if o not in ('nome', 'data'):
                raise HTTPException(400)
            return o
        def passa(o: str = 'nome'):
            return o
        @app.get('/x')
        def x({parametro}):
            return db.execute(f'{IN_ORDINE}{{o}}').fetchall()  # QUI
        """)
    assert (trovato is not None) is sicuro


@pytest.mark.parametrize("campo,sicuro", [
    ("o: Literal['nome', 'data']", True),
    ("o: str = Field(pattern=r'^\\w+$')", True),
    ("o: int", True),
    ("o: str", False),
    ("o: str = Field(max_length=20)", False),
])
def test_campi_di_un_modello_pydantic(campo, sicuro):
    trovato = fastapi(f"""
        class Filtro(BaseModel):
            {campo}
        @app.post('/x')
        def x(f: Filtro):
            return db.execute('{IN_ORDINE}' + f.o).fetchall()  # QUI
        """)
    assert (trovato is not None) is sicuro


@pytest.mark.parametrize("controllo,sicuro", [
    ("if v not in ('nome', 'data'):\n            raise ValueError(v)\n        return v", True),
    ("if not v:\n            raise ValueError(v)\n        return v", False),
])
def test_validatore_di_un_modello_pydantic(controllo, sicuro):
    trovato = fastapi(f"""
class Filtro(BaseModel):
    o: str
    @field_validator('o')
    @classmethod
    def controlla(cls, v):
        {controllo}
@app.post('/x')
def x(f: Filtro):
    return db.execute('{IN_ORDINE}' + f.o).fetchall()  # QUI
""")
    assert (trovato is not None) is sicuro


@pytest.mark.parametrize("campo,sicuro", [
    ("fields.Str(validate=validate.OneOf(['nome', 'data']))", True),
    ("fields.Int()", True),
    ("fields.Str(validate=validate.Regexp(r'^[a-z]+$'))", True),
    ("fields.Str(validate=validate.Regexp(r'[a-z]+'))", False),
    ("fields.Str(validate=validate.Length(max=20))", False),
    ("fields.Str()", False),
])
def test_schema_di_marshmallow(campo, sicuro):
    trovato = motivo("sql", f"""
        from marshmallow import Schema, fields, validate
        class Filtro(Schema):
            o = {campo}
        @app.post('/x')
        def x():
            dati = Filtro().load(request.get_json())
            return str(db.execute(f"{IN_ORDINE}{{dati['o']}}").fetchall())  # QUI
        """)
    assert (trovato is not None) is sicuro


def test_la_zona_precisa_non_copre_l_operazione_accanto():
    testo = FLASK + textwrap.dedent("""
        @app.get('/x')
        def x():
            n, t = int(request.args['n']), request.args['t']
            return str((db.execute(f'select * from t where id={n}'), db.execute(f'select * from {t}')))
        """)
    riga = len(testo.splitlines())
    ultima = testo.splitlines()[-1]
    prove = ProvePython({"app.py": testo})
    for pezzo, sicuro in (("db.execute(f'select * from t where id={n}')", True), ("db.execute(f'select * from {t}')", False)):
        c = ultima.index(pezzo) + 1
        assert (prove.motivo("app.py", "sql", (riga, c, riga, c + len(pezzo))) is not None) is sicuro


AIUTANTE = """
import subprocess
def esegui(comando):
    return subprocess.check_output(comando, shell=True)
"""


@pytest.mark.parametrize("altri,sicuro", [
    ({"app.py": "from aiuto import esegui\nesegui('git status')\n"}, True),
    # la chiamano solo i collaudi: chi la chiama davvero non si vede
    ({"tests/test_aiuto.py": "from aiuto import esegui\nesegui('git status')\n"}, False),
    # il pacchetto la offre a chi lo usa
    ({"app.py": "from aiuto import esegui\nesegui('git status')\n", "__init__.py": "from .aiuto import esegui\n"}, False),
    # una chiamata su due porta un dato da fuori
    ({"app.py": "import sys\nfrom aiuto import esegui\nesegui('git status')\nesegui(sys.argv[1])\n"}, False),
    # passata a qualcuno che la chiamera' con cio' che vuole
    ({"app.py": "from aiuto import esegui\nesegui('git status')\nregistra(esegui)\n"}, False),
    ({}, False),
])
def test_un_aiutante_e_a_posto_solo_se_si_vedono_tutti_quelli_che_lo_chiamano(altri, sicuro):
    trovato = ProvePython({"aiuto.py": AIUTANTE, **altri}).motivo("aiuto.py", "shell", (4, None, 4, None))
    assert (trovato is not None) is sicuro


@pytest.mark.parametrize("prima_dell_uso,sicuro", [
    ("pass", True),
    ("opzioni.ordine = request.args['o']", False),
    ("sistema(opzioni)", False),
    ("opzioni = altre()", False),
])
def test_un_campo_controllato_resta_tale_finche_nessuno_tocca_l_oggetto(prima_dell_uso, sicuro):
    trovato = motivo("sql", f"""
        def elenco(opzioni):
            if opzioni.ordine not in ('nome', 'data'):
                raise ValueError(opzioni.ordine)
            {prima_dell_uso}
            return db.execute('{IN_ORDINE}' + opzioni.ordine).fetchall()  # QUI
        """)
    assert (trovato is not None) is sicuro


def test_un_elenco_che_ammette_il_vuoto_resta_segnato_su_due_strade():
    """Di qua un elenco con dentro "", di la' uno senza: il sito vuoto (`javascript:...`) puo' ancora passare."""
    di_qua, di_la = Prova("elenco", simboli="vuoto"), Prova("elenco")
    assert [p.simboli for p in prove_comuni([(di_qua,), (di_la,)])] == ["vuoto"]
    assert [p.simboli for p in prove_comuni([(di_la,), (Prova("numero"),)])] == [""]


def test_la_nota_dice_i_nomi_come_sono_scritti_nel_file():
    """`pagina·57` e' il nome che il traduttore da' alla variabile di un blocco: chi legge conosce solo `pagina`."""
    nota = spiega("path", (Motivo(M_("preso dall'elenco fisso {elenco}", elenco="pagina·57"), "a.js", 4),), "a.js", 9)
    assert "pagina (riga 4)" in nota and "·" not in nota.en
