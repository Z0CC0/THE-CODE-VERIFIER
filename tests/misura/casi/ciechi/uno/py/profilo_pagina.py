import re

from flask import Flask, render_template_string, request

app = Flask(__name__)

PAGE = """
<!doctype html>
<h1>{{ name }}</h1>
<section class="bio">{{ bio|safe }}</section>
"""


def strip_scripts(text):
    return re.sub(r"(?is)<script.*?>.*?</script>", "", text)


@app.route("/profile/preview", methods=["POST"])
def profile_preview():
    name = request.form.get("name", "")
    bio = strip_scripts(request.form.get("bio", ""))
    return render_template_string(PAGE, name=name, bio=bio)
