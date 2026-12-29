const parametri = new URLSearchParams(window.location.search);
const titolo = document.querySelector('#titolo');
titolo.textContent = 'Risultati per ' + parametri.get('cerca');
