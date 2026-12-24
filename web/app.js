import { byteLength, checkOf, MAX_BYTES, proofOf, seal, unseal } from './send-crypto.mjs';

const $ = (id) => document.getElementById(id);
const panel = $('panel');

const ERRORS = {
  rate_limited: 'Too many requests from your network. Please come back a little later.',
  busy: 'This server cannot store more links right now. Please try again later.',
  network: 'The connection was lost. Please try again.',
  wrong_pass: 'This passphrase does not fit.',
  no_pass: 'Type the passphrase first.',
  too_long: 'This is more than 10 KB of text. Please send a shorter piece.',
  crypto: 'This browser cannot encrypt here. Open the page over https in a current browser.'
};
const errorText = (code) => ERRORS[code] ?? 'Something went wrong on the server. Please try again.';
const when = (iso) => new Date(iso).toLocaleString(undefined, { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' });
const times = (n) => (n === 1 ? 'once' : `${n} times`);

async function api(body) {
  try {
    const res = await fetch('/api/send', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return await res.json();
  } catch {
    return { ok: false, error: 'network' };
  }
}

// text always goes in as text, never as html
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c != null));
  return node;
}
const show = (...nodes) => panel.replaceChildren(...nodes.filter((n) => n != null));
const message = (title, text) => {
  const h = el('h2', { tabIndex: -1 }, title);
  show(h, el('p', { className: 'soft' }, text));
  return h;
};
const head = (title, lead) => {
  document.title = title;
  $('title').textContent = title;
  $('lead').textContent = lead;
};
const errorLine = () => {
  const p = el('p', { className: 'bad small', role: 'alert', hidden: true });
  p.say = (code) => { p.hidden = !code; p.textContent = code ? errorText(code) : ''; };
  return p;
};

function copyButton(text, label) {
  const b = el('button', { type: 'button' }, label);
  b.onclick = async () => {
    try {
      await navigator.clipboard.writeText(text);
      b.textContent = 'Copied';
    } catch {
      b.textContent = 'Could not copy';
    }
    setTimeout(() => (b.textContent = label), 2000);
  };
  return b;
}
function linkBox(id, label, url) {
  const input = el('input', { id, type: 'text', readOnly: true, value: url, onfocus: (e) => e.target.select() });
  return el('div', { className: 'field' }, el('label', { htmlFor: id }, label), el('div', { className: 'copy' }, input, copyButton(url, 'Copy link')));
}
function passField(hint) {
  const input = el('input', { id: 'pass', type: 'password', autocomplete: 'off', maxLength: 200 });
  return [input, el('div', { className: 'field' }, el('label', { htmlFor: 'pass' }, 'Passphrase'), input, el('p', { className: 'soft small' }, hint))];
}
const choice = (id, label, options, value) => {
  const select = el('select', { id }, ...options.map(([v, t]) => el('option', { value: v }, t)));
  select.value = value;
  return [select, el('div', { className: 'field' }, el('label', { htmlFor: id }, label), select)];
};

function sendPage() {
  head('Send a password safely', 'Turn it into a link that opens once. After that the text is deleted.');
  const text = el('textarea', { id: 'text', rows: 5, autocomplete: 'off', spellcheck: false, placeholder: 'A password, a key or a private note' });
  const [ttl, ttlField] = choice('ttl', 'Delete it, if nobody opens it, after', [['hour', '1 hour'], ['day', '1 day'], ['week', '1 week']], 'day');
  const [views, viewsField] = choice('views', 'Times it can be opened', [1, 2, 3, 5, 10].map((n) => [n, n]), '1');
  const [pass, passBox] = passField('The person needs the link and this word. Send them separately.');
  passBox.hidden = true;
  const use = el('input', { type: 'checkbox', onchange: () => { passBox.hidden = !use.checked; if (use.checked) pass.focus(); } });
  const button = el('button', { className: 'main', disabled: true }, 'Create link');
  const error = errorLine();
  text.oninput = () => (button.disabled = !text.value.trim());
  const form = el('form', {},
    el('div', { className: 'field' }, el('label', { htmlFor: 'text' }, 'What do you want to send?'), text),
    el('div', { className: 'row' }, ttlField, viewsField),
    el('div', { className: 'field' }, el('label', { className: 'tick' }, use, 'Also ask for a passphrase')), passBox, error, button);
  form.onsubmit = async (e) => {
    e.preventDefault();
    if (byteLength(text.value) > MAX_BYTES) return error.say('too_long');
    if (use.checked && !pass.value) return error.say('no_pass');
    error.say('');
    button.disabled = true;
    try {
      const s = await seal(text.value, { passphrase: use.checked ? pass.value : undefined });
      const r = await api({ op: 'create', data: s.data, proofHash: s.proofHash, ttl: ttl.value, views: Number(views.value), pass: s.pass, statusHash: s.statusHash });
      if (r.ok) return done(r, s, Number(views.value), use.checked);
      error.say(r.error);
    } catch {
      error.say('crypto');
    }
    button.disabled = false;
  };
  show(form);
}

function done(r, s, views, withPass) {
  const h = el('h2', { tabIndex: -1 }, 'Your link is ready');
  show(h,
    el('p', { className: 'soft' }, `It shows the text ${times(views)}. Without a visit it stops working on ${when(r.expiresAt)}.`),
    linkBox('link', 'Send this link', `${location.origin}/open#${r.id}.${s.secret}`),
    withPass ? el('p', { className: 'soft small' }, 'Send the passphrase another way, for example by phone. Five wrong tries delete the text.') : null,
    linkBox('own', 'Keep this link for yourself', `${location.origin}/status#${r.id}.${s.status}`),
    el('p', { className: 'soft small' }, 'It shows whether the text was opened and lets you delete it. Copy both now: the server does not have the keys and cannot show these links again.'),
    el('button', { type: 'button', onclick: sendPage }, 'Send something else'));
  h.focus();
}

const BROKEN = ['This link is not complete', 'Part of it was lost on the way. Copy the whole link and open it again. Nothing has been deleted.'];
const GONE = ['There is nothing here any more', 'The time for this link has run out, or the address has a mistake in it. Ask for a new link.'];
// everything after # stays in the browser: the server does not see it in the request
const parse = () => /^#([\w-]{22})\.([\w-]{43})$/.exec(location.hash.trim());

// what both link pages do first; run is old when another link was pasted into the same tab meanwhile
let turn = 0;
async function load(op, kind, next) {
  const mine = ++turn;
  message('Checking the link', '');
  const m = parse();
  if (!m) return message(...BROKEN);
  try {
    const proof = await proofOf(m[2], kind);
    const r = await api({ op, id: m[1], proof });
    if (mine !== turn) return;
    if (r.ok) next(r, { id: m[1], secret: m[2], proof });
    else if (r.error === 'gone') message(...GONE);
    else if (r.error === 'broken') message(...BROKEN);
    else message('The link could not be checked', errorText(r.error));
  } catch {
    message('The link could not be checked', errorText('crypto'));
  }
}

function openPage(info, link) {
  if (info.state !== 'ready') {
    const said = {
      destroyed: ['The sender deleted this text', 'Nobody can open it now. Ask the sender if you still need it.'],
      locked: ['The text was deleted after five wrong passphrases', 'Nobody can open it now. Ask the sender to send it again.']
    }[info.state] ?? ['This link has already been used', `It was opened${info.viewsTotal > 1 ? ` ${info.viewsTotal} times, first` : ''} on ${when(info.openedAt)}, and the text was deleted. If that was not you, tell the sender now: the password or key has to be changed.`];
    return message(...said);
  }
  const once = info.viewsLeft <= 1;
  const tries = info.pass?.triesLeft;
  const [pass, passBox] = info.pass ? passField(`The sender gave it to you separately. ${tries === 1 ? 'One try left' : `${tries} tries left`}, then the text is deleted.`) : [];
  const button = el('button', { className: 'main' }, 'Show it');
  const error = errorLine();
  const form = el('form', {}, passBox, error, button);
  form.onsubmit = async (e) => {
    e.preventDefault();
    if (pass && !pass.value) return error.say('no_pass');
    button.disabled = true;
    let r;
    try {
      const check = pass && (await checkOf(link.secret, pass.value, info.pass.salt));
      r = await api({ op: 'open', id: link.id, proof: link.proof, check });
    } catch {
      button.disabled = false;
      return error.say('crypto');
    }
    if (r.data) {
      try {
        return reveal(await unseal(link.secret, r.data, pass && { passphrase: pass.value, salt: info.pass.salt }), r.viewsLeft);
      } catch {
        return message('The text cannot be read', 'It does not fit the key in this link. Ask for it to be sent again.');
      }
    }
    if (r.ok) return openPage(r, link);
    if (r.error === 'gone') return message(...GONE);
    if (r.error === 'wrong_pass') {
      openPage({ ...info, pass: { ...info.pass, triesLeft: tries - 1 } }, link).say('wrong_pass');
      return $('pass').focus();
    }
    button.disabled = false;
    error.say(r.error);
  };
  show(el('h2', {}, `This text can be shown ${times(info.viewsLeft)}`),
    el('p', { className: 'soft' }, `Make sure you can save it, for example in your password manager. ${once ? 'After you press the button the link stops working.' : 'Each press of the button uses one view.'} It works until ${when(info.expiresAt)}.`),
    form);
  return error;
}

function reveal(text, left) {
  const h = el('h2', { tabIndex: -1 }, 'Here it is');
  show(h, el('pre', { tabIndex: 0 }, text), copyButton(text, 'Copy'),
    el('p', { className: 'soft small' }, left > 0 ? `Save it before you close this page. This link can show it ${left === 1 ? 'one more time' : `${left} more times`}.` : 'Save it before you close this page. It is already deleted on the server, and the link will not show it again.'));
  h.focus();
}

function statusPage(info, link) {
  const until = when(info.expiresAt);
  const at = info.openedAt && when(info.openedAt);
  const [title, text] = {
    destroyed: () => ['You deleted the text', `${at ? `It was opened before that, first on ${at}.` : 'Nobody opened it.'} This page stays until ${until}.`],
    locked: () => ['Deleted after five wrong passphrases', 'Someone had the link but not the passphrase. If the password matters, change it.'],
    opened: () => ['Opened and deleted', `The text was opened${info.viewsTotal > 1 ? ` ${info.viewsTotal} times, first` : ''} on ${at}. If that was not the person you sent it to, change the password now.`],
    ready: () => at
      ? [`Opened ${info.viewsTotal - info.viewsLeft} of ${info.viewsTotal} times`, `First on ${at}. It works until ${until}.`]
      : ['Not opened yet', `It can be opened ${times(info.viewsTotal)} until ${until}. After that it is deleted.`]
  }[info.state]();
  message(title, text);
  if (info.state !== 'ready') return;
  const error = errorLine();
  const button = el('button', { type: 'button' }, 'Delete now');
  button.onclick = async () => {
    if (!button.classList.contains('danger')) {
      button.className = 'danger';
      button.textContent = 'Yes, delete it';
      return;
    }
    button.disabled = true;
    const r = await api({ op: 'destroy', id: link.id, proof: link.proof });
    if (r.ok) return statusPage(r, link);
    if (r.error === 'gone') return message(...GONE);
    button.disabled = false;
    error.say(r.error);
  };
  panel.append(error, button);
}

function route() {
  if (location.pathname === '/open') {
    head('Someone sent you a private text', 'Open it when you are ready to save it.');
    void load('peek', 'proof', openPage);
  } else if (location.pathname === '/status') {
    head('Your link', 'This page shows what happened to your text. It cannot show the text itself.');
    void load('status', 'status', statusPage);
  } else sendPage();
}
addEventListener('hashchange', route);
route();
