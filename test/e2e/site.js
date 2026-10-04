// A tiny fake website with the kinds of forms the extension has to handle.
import http from 'node:http';

const page = (title, body) => `<!doctype html><meta charset="utf-8"><title>${title}</title>
<style>body{font:16px system-ui;padding:40px} input{display:block;margin:8px 0;padding:8px;width:280px}</style>${body}`;

export function startSite() {
  const submissions = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        submissions.push({ path: url.pathname, form: Object.fromEntries(new URLSearchParams(body)) });
        res.writeHead(302, { location: '/welcome' });
        res.end();
      });
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    if (url.pathname === '/login') {
      res.end(page('Login', `<h1>Sign in</h1><form method="post" action="/login">
        <input name="email" type="email" autocomplete="username" placeholder="Email">
        <input name="pass" type="password" autocomplete="current-password" placeholder="Password">
        <button type="submit">Sign in</button></form>`));
    } else if (url.pathname === '/signup') {
      res.end(page('Sign up', `<h1>Create account</h1><form method="post" action="/signup">
        <input name="email" type="email" placeholder="Email">
        <input name="pw1" type="password" autocomplete="new-password" placeholder="New password">
        <input name="pw2" type="password" autocomplete="new-password" placeholder="Repeat password">
        <button type="submit">Create account</button></form>`));
    } else if (url.pathname === '/spa') {
      // Formless single-page-app login rendered by JS after a delay.
      res.end(page('SPA', `<div id="app"></div><script>
        setTimeout(() => { document.getElementById('app').innerHTML =
          '<div><input id="u" placeholder="Username"><input id="p" type="password" placeholder="Password"><button id="go">Log in</button></div>';
          document.getElementById('go').onclick = () => { document.getElementById('app').textContent = 'Logged in'; }; }, 300);
      </script>`));
    } else if (url.pathname === '/keys') {
      // A developer dashboard showing an API key to copy.
      res.end(page('API keys', `<h1>Your API keys</h1><p>Secret key: <code id="key">sk_live_abcdefghijklmnopqrstuvwx</code></p>`));
    } else {
      res.end(page('Welcome', '<h1>Welcome!</h1>'));
    }
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, origin: `http://127.0.0.1:${server.address().port}`, submissions })));
}
