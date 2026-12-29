import DOMPurify from 'dompurify';
import { marked } from 'marked';

const testo = decodeURIComponent(window.location.hash.slice(1));
document.querySelector('#nota').innerHTML = DOMPurify.sanitize(marked.parse(testo));
