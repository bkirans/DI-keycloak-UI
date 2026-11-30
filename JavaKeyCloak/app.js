const $ = (id) => document.getElementById(id);
const loginView = $('login-view'), welcomeView = $('welcome-view');
const form = $('login-form'), msg = $('message'), submit = $('submit');

function showMessage(text) { msg.textContent = text; msg.hidden = !text; }

function showWelcome(user) {
  $('w-name').textContent = user.name;
  $('w-username').textContent = user.username;
  $('w-email').textContent = user.email ?? '—';
  $('w-roles').textContent = user.roles.length ? user.roles.join(', ') : '—';
  loginView.hidden = true; welcomeView.hidden = false;
}

function showLogin() {
  welcomeView.hidden = true; loginView.hidden = false;
  form.reset(); showMessage(''); $('username').focus();
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();               // credentials go via fetch (POST body), never in the URL
  showMessage('');
  const username = $('username').value.trim(), password = $('password').value;
  if (!username || !password) return showMessage('Enter your username and password.');

  submit.disabled = true; submit.textContent = 'Signing in…';
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.authenticated) { $('password').value = ''; showWelcome(data.user); }
    else { $('password').value = ''; showMessage(data.message || 'Sign-in failed.'); $('password').focus(); }
  } catch {
    showMessage('Network error. Check your connection and try again.');
  } finally {
    submit.disabled = false; submit.textContent = 'Sign in';
  }
});

$('logout').addEventListener('click', async () => {
  await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
  showLogin();
});

// Restore an existing session on page load
fetch('/api/me', { credentials: 'same-origin' })
  .then((r) => (r.ok ? r.json() : null))
  .then((d) => d?.authenticated && showWelcome(d.user))
  .catch(() => {});
