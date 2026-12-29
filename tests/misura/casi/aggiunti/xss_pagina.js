const parametri = new URLSearchParams(window.location.search);
const titolo = document.querySelector('#titolo');
titolo.innerHTML = 'Risultati per ' + parametri.get('cerca');
