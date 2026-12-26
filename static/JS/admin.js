(function () {
  'use strict';
  const { $, h, api, msg, clear, header } = UI;
  header('/admin');
  let token = '';
  try { token = sessionStorage.getItem('chainvote.admin') || ''; } catch (_) { /* ignore */ }

  async function refresh() {
    const [info, v] = await Promise.all([api('info'), api('admin/voters', { admin: token })]);
    const stats = $('#stats'); clear(stats);
    [[info.status, 'status'], [info.eligible_voters, 'eligible voters'], [info.credentials_issued, 'credentials issued'],
     [info.votes_confirmed, 'votes in chain'], [info.pending, 'votes pending'], [info.blocks, 'blocks']]
      .forEach(([val, l]) => stats.append(h('div', { class: 'stat' }, h('b', { text: String(val) }), h('span', { text: l }))));
    const body = $('#voters'); clear(body);
    v.voters.forEach((x) => body.append(h('tr', {}, h('td', { class: 'mono', text: x.voter_id }), h('td', { text: x.issued ? 'issued' : 'not yet' }))));
    $('#closeBtn').disabled = info.status !== 'open';
  }

  async function unlock(t) {
    token = t;
    try {
      await refresh();
      try { sessionStorage.setItem('chainvote.admin', token); } catch (_) { /* ignore */ }
      $('#loginCard').hidden = true; $('#panel').hidden = false;
    } catch (e) { msg($('#loginMsg'), 'bad', e.message); }
  }

  $('#loginForm').addEventListener('submit', (ev) => { ev.preventDefault(); unlock($('#tok').value.trim()); });

  $('#addForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const out = $('#addMsg'), box = $('#codeBox');
    try {
      const r = await api('admin/voters', { admin: token, body: { voter_id: $('#newId').value.trim() } });
      box.hidden = false; clear(box);
      box.append('Give this to the voter now. It will not be shown again. ID: ', h('b', { text: r.voter_id }), '  Code: ', h('b', { class: 'mono', text: r.access_code }));
      msg(out, 'ok', 'Voter added.'); $('#newId').value = ''; await refresh();
    } catch (e) { box.hidden = true; msg(out, 'bad', e.message); }
  });

  const MIN_SPIN_MS = 600; // mining takes milliseconds, so keep the spinner up long enough to see

  /** Run a mining request with a spinner, with the button off so it can't be sent twice. */
  async function mining(label, path, done) {
    const out = $('#ctlMsg'), close = $('#closeBtn');
    close.disabled = true;
    msg(out, 'warn', '');
    out.append(h('span', { class: 'spinner', 'aria-hidden': 'true' }), label);
    try {
      const [r] = await Promise.all([api(path, { admin: token, body: {} }), new Promise((ok) => setTimeout(ok, MIN_SPIN_MS))]);
      msg(out, 'ok', done(r));
      await refresh(); // leaves the button off once the election is closed
    } catch (e) { msg(out, 'bad', e.message); close.disabled = false; }
  }

  $('#closeBtn').addEventListener('click', () => {
    if (!window.confirm('Mine all pending votes and close the election? No more votes will be accepted.')) return;
    mining('Mining pending votes and closing…', 'admin/close', (r) => (r.mined_votes ? 'Mined ' + r.mined_votes + ' pending vote(s).' : 'Nothing to mine.') + ' Election closed in block #' + r.block + '.');
  });
  $('#newForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!window.confirm('Replace the current election and reset all credentials?')) return;
    try {
      await api('admin/election', { admin: token, body: { title: $('#eTitle').value, candidates: $('#eCands').value.split('\n') } });
      msg($('#newMsg'), 'ok', 'New election created.'); await refresh();
    } catch (e) { msg($('#newMsg'), 'bad', e.message); }
  });

  if (token) unlock(token);
})();