"""Le prove (tcv.prove) con i moduli e gli schemi che controllano la richiesta: Django, Django REST framework, WTForms,
JSON Schema. Prima cio' che sembra controllato e non lo e'."""

import pytest
from test_prove_python import motivo

NON_BASTA = {
    "django CharField": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.CharField(max_length=20)
        def vista(request):
            form = Filtro(request.GET)
            if not form.is_valid():
                return None
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django data grezza": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
        def vista(request):
            form = Filtro(request.GET)
            if not form.is_valid():
                return None
            o = form.data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django GET grezzo": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
        def vista(request):
            form = Filtro(request.GET)
            if not form.is_valid():
                return None
            o = request.GET['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django clean che cambia": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
            def clean(self):
                dati = super().clean()
                dati['ordina'] = self.data['altro']
                return dati
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django clean_campo che non controlla": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.CharField()
            def clean_ordina(self):
                return self.cleaned_data['ordina'].strip()
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django clean_campo che torna altro": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
            def clean_ordina(self):
                return self.data['ordina']
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django scelte cambiate in __init__": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.fields['ordina'].choices = [(k, k) for k in self.data]
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django scelte cambiate fuori": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
        def vista(request):
            form = Filtro(request.GET)
            form.fields['ordina'].choices = [(k, k) for k in request.GET]
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django scelte da funzione": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=scelte)
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django altro campo": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['altro']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django campo riscritto": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            form.cleaned_data['ordina'] = request.GET['x']
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django regex senza ancore": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.RegexField(regex=r'[a-z]+')
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django validatore al contrario": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.CharField(validators=[RegexValidator(r'^[a-z]+$', inverse_match=True)])
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms senza validate": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = SelectField('o', choices=[('nome', 'Nome'), ('data', 'Data')])

        @app.get('/x')
        def x():
            form = Filtro()
            o = form.ordina.data
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms validate non guardato": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = SelectField('o', choices=[('nome', 'Nome'), ('data', 'Data')])

        @app.get('/x')
        def x():
            form = Filtro()
            form.validate()
            o = form.ordina.data
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms ramo sbagliato": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = SelectField('o', choices=[('nome', 'Nome'), ('data', 'Data')])

        @app.get('/x')
        def x():
            form = Filtro()
            if form.validate():
                return ''
            o = form.ordina.data
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms solo lunghezza": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = StringField('o', validators=[Length(max=20)])

        @app.get('/x')
        def x():
            form = Filtro()
            if not form.validate_on_submit():
                return ''
            o = form.ordina.data
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms senza controllo delle scelte": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = SelectField('o', choices=[('nome', 'Nome')], validate_choice=False)

        @app.get('/x')
        def x():
            form = Filtro()
            if not form.validate_on_submit():
                return ''
            o = form.ordina.data
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms un altro modulo": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = SelectField('o', choices=[('nome', 'Nome')])

        @app.get('/x')
        def x():
            form = Filtro()
            altro = Filtro(request.args)
            if not form.validate_on_submit():
                return ''
            o = altro.ordina.data
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "drf CharField": ("sql", """
        from rest_framework import serializers
        class Filtro(serializers.Serializer):
            ordina = serializers.CharField()
        def vista(request):
            s = Filtro(data=request.data)
            s.is_valid(raise_exception=True)
            o = s.validated_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "drf initial_data": ("sql", """
        from rest_framework import serializers
        class Filtro(serializers.Serializer):
            ordina = serializers.ChoiceField(['nome', 'data'])
        def vista(request):
            s = Filtro(data=request.data)
            s.is_valid(raise_exception=True)
            o = s.initial_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "drf validate_campo che non ferma": ("sql", """
        from rest_framework import serializers
        class Filtro(serializers.Serializer):
            ordina = serializers.CharField()
            def validate_ordina(self, v):
                if v not in ('nome', 'data'):
                    print('no')
                return v
        def vista(request):
            s = Filtro(data=request.data)
            s.is_valid(raise_exception=True)
            o = s.validated_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema stringa": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'type': 'string'}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            jsonschema.validate(d, SCHEMA)
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema altro campo": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'enum': ['nome']}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            jsonschema.validate(d, SCHEMA)
            o = d['p']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema errore ignorato": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'enum': ['nome']}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            try:
                jsonschema.validate(d, SCHEMA)
            except jsonschema.ValidationError:
                pass
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema dopo": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'enum': ['nome']}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            x = db.execute('select * from t order by ' + d['o']).fetchall()  # QUI
            jsonschema.validate(d, SCHEMA)
            return x
        """),
    "jsonschema altra parte": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'enum': ['nome']}}, 'required': ['o']}
        @app.get('/x')
        def x():
            jsonschema.validate(request.get_json(), SCHEMA)
            o = request.args['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema schema dalla richiesta": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': request.args}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            jsonschema.validate(d, SCHEMA)
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema is_valid non guardato": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'enum': ['nome']}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            jsonschema.Draft7Validator(SCHEMA).is_valid(d)
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema modello senza ancore": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'pattern': '[a-z]+'}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            jsonschema.validate(d, SCHEMA)
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
}

BASTA = {
    "django": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
        def vista(request):
            form = Filtro(request.GET)
            if not form.is_valid():
                return None
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django get": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=[('nome', 'Nome'), ('data', 'Data')])
        def vista(request):
            form = Filtro(request.GET)
            if form.is_valid():
                o = form.cleaned_data.get('ordina') or 'nome'
                return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django intero": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.IntegerField()
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            return db.execute(f"select * from t where id = {form.cleaned_data['ordina']}").fetchall()  # QUI
        """),
    "django clean_campo": ("sql", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.CharField()
            def clean_ordina(self):
                v = self.cleaned_data['ordina']
                if v not in ('nome', 'data'):
                    raise forms.ValidationError('no')
                return v
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "django slug": ("path", """
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.SlugField()
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            return open('/srv/' + form.cleaned_data['ordina'] + '.txt').read()  # QUI
        """),
    "django scelte di modulo": ("sql", """
        SCELTE = (('nome', 'Nome'), ('data', 'Data'))
        from django import forms
        class Filtro(forms.Form):
            ordina = forms.ChoiceField(choices=SCELTE)
        def vista(request):
            form = Filtro(request.GET)
            form.is_valid()
            o = form.cleaned_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = SelectField('o', choices=[('nome', 'Nome'), ('data', 'Data')])

        @app.get('/x')
        def x():
            form = Filtro()
            if not form.validate_on_submit():
                return ''
            o = form.ordina.data
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "wtforms AnyOf": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = StringField('o', validators=[AnyOf(['nome', 'data'])])

        @app.get('/x')
        def x():
            form = Filtro(request.args)
            if form.validate():
                o = form.ordina.data
                return db.execute('select * from t order by ' + o).fetchall()  # QUI
            abort(400)
        """),
    "wtforms intero": ("sql", """
        from flask_wtf import FlaskForm
        from wtforms import IntegerField, SelectField, StringField
        from wtforms.validators import AnyOf, Length, Regexp
        class Filtro(FlaskForm):
            ordina = IntegerField('o')

        @app.get('/x')
        def x():
            form = Filtro(request.args)
            return db.execute(f'select * from t limit {form.ordina.data}').fetchall()  # QUI
        """),
    "drf": ("sql", """
        from rest_framework import serializers
        class Filtro(serializers.Serializer):
            ordina = serializers.ChoiceField(['nome', 'data'])
        def vista(request):
            s = Filtro(data=request.data)
            s.is_valid(raise_exception=True)
            o = s.validated_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "drf validate_campo": ("sql", """
        from rest_framework import serializers
        class Filtro(serializers.Serializer):
            ordina = serializers.CharField()
            def validate_ordina(self, v):
                if v not in ('nome', 'data'):
                    raise serializers.ValidationError('no')
                return v
        def vista(request):
            s = Filtro(data=request.data)
            s.is_valid(raise_exception=True)
            o = s.validated_data['ordina']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'enum': ['nome', 'data']}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            jsonschema.validate(d, SCHEMA)
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema con errore": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'type': 'string', 'pattern': '^[a-z_]+$'}}, 'required': ['o']}
        @app.get('/x')
        def x():
            d = request.get_json()
            try:
                jsonschema.validate(instance=d, schema=SCHEMA)
            except jsonschema.ValidationError as e:
                return str(e), 400
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
    "jsonschema is_valid": ("sql", """
        import jsonschema
        SCHEMA = {'type': 'object', 'properties': {'o': {'enum': ['nome', 'data']}}, 'required': ['o']}
        V = jsonschema.Draft7Validator(SCHEMA)
        @app.get('/x')
        def x():
            d = request.get_json()
            if not V.is_valid(d):
                abort(400)
            o = d['o']
            return db.execute('select * from t order by ' + o).fetchall()  # QUI
        """),
}


@pytest.mark.parametrize("nome", NON_BASTA)
def test_un_modulo_che_non_controlla_non_prova_niente(nome):
    assert motivo(*NON_BASTA[nome]) is None


@pytest.mark.parametrize("nome", BASTA)
def test_un_modulo_che_controlla_prova_il_campo(nome):
    trovato = motivo(*BASTA[nome])
    assert trovato is not None and "controlla" in trovato
