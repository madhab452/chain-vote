(function () {
  'use strict';
  const { $, h, api, msg, store, unstore, header } = UI;
  const L = VoteLib;
  header('/');

  let info = null;      // /api/info
  let cred = null;      // {election_id, token, signature}
  const KEY = 'chainvote.credential';

  const lock = (card, on) => card.classList.toggle('locked', on);

  function renderCandidates() {
    const box = $('#cands'); UI.clear(box);
    info.candidates.forEach((c) => {
      box.append(h('label', { class: 'cand' },
        h('input', { type: 'radio', name: 'cand', value: c.id, required: '' }), h('span', { text: c.name })));
    });
  }

  function refreshState() {
    const open = info.status === 'open';
    $('#title').textContent = info.title;
    const s = $('#status'); s.className = 'pill ' + info.status; s.textContent = open ? 'Voting open' : 'Voting closed';
    lock($('#card1'), !open);
    const have = !!cred && open;
    lock($('#card2'), !have);
    $('#voteBtn').disabled = !have || !!receiptHash;
    $('#num1').classList.toggle('done', !!cred);
    if (!open) msg($('#authMsg'), 'warn', 'Voting is closed. You can still audit the result.');
  }

  function setCredential(c) {
    if (receiptHash && c.token !== votedToken) clearReceipt(); // a different ballot: allow it to vote
    cred = c; store(KEY, c);
    $('#cred').value = c.token + '.' + c.signature;
    refreshState();
  }

  async function load() {
    // info = await api('info');

    const data = await api('info');

    if (!data || !data.public_key || !data.public_key.n || !data.public_key.e) {
        throw new Error('Invalid election information received from server.');
    }

    info = data;
    renderCandidates();
    const saved = store(KEY);
    if (saved && saved.election_id === info.election_id) {
      const n = L.hexBig(info.public_key.n), e = L.hexBig(info.public_key.e);
      if (await L.verifySig(L.voteMessage(info.election_id, saved.token), L.hexBig(saved.signature), n, e)) {
        cred = saved; $('#cred').value = saved.token + '.' + saved.signature;
        msg($('#authMsg'), 'ok', 'A saved credential for this election was found in this browser.');
      }
    } else if (saved) { unstore(KEY); }
    const receipt = store('chainvote.receipt');
    if (receipt && receipt.election_id === info.election_id) showReceipt(receipt.hash, receipt.token || (cred && cred.token));
    refreshState();
  }

  /* ---- step 1: blind signature ---- */
  $('#authForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const out = $('#authMsg'), btn = $('#authBtn');
    btn.disabled = true; msg(out, 'warn', 'Creating and blinding your token…');
    try {
      const n = L.hexBig(info.public_key.n), e = L.hexBig(info.public_key.e);
      const token = L.newToken();
      const { blinded, r } = await L.blind(L.voteMessage(info.election_id, token), n, e);
      const res = await api('register', { body: { voter_id: $('#vid').value.trim(), access_code: $('#code').value.trim(), blinded: L.bigHex(blinded) } });
      const sig = L.unblind(L.hexBig(res.blind_signature), r, n);
      if (!(await L.verifySig(L.voteMessage(info.election_id, token), sig, n, e))) throw new Error('The registrar returned an invalid signature.');
      setCredential({ election_id: info.election_id, token, signature: L.bigHex(sig) });
      $('#code').value = '';
      msg(out, 'ok', 'Credential issued and verified. The registrar never saw your token. You can vote now.');
    } catch (err) { msg(out, 'bad', err.message); }
    btn.disabled = false;
  });

  $('#importBtn').addEventListener('click', async () => {
    const out = $('#credMsg');
    const credStr = $('#cred').value.trim();
    if (!credStr) { msg(out, 'bad', 'Please enter a credential.'); return; }
    const [token, signature] = credStr.split('.');
    if (!token || !signature) { msg(out, 'bad', 'Invalid credential format.'); return; }
    const n = L.hexBig(info.public_key.n), e = L.hexBig(info.public_key.e);
    if (!(await L.verifySig(L.voteMessage(info.election_id, token), L.hexBig(signature), n, e))) {
      msg(out, 'bad', 'The credential is invalid.');
      return;
    }
    setCredential({ election_id: info.election_id, token, signature });
    msg(out, 'ok', 'Credential imported and verified.');
    
  });


  /* ---- step 2: cast vote ---- */
  let receiptHash = null;
  let votedToken = null; // the token the receipt belongs to

  function showReceipt(hash, token) {
    receiptHash = hash;
    votedToken = token;

    $('#receipt').textContent = hash;
    $('#card3').classList.remove('locked');
    $('#checkBtn').disabled = false;
    $('#voteBtn').disabled = true;
  }

  /** Forget the previous ballot's receipt and reset steps 2 and 3. */
  function clearReceipt() {
    receiptHash = votedToken = null;
    unstore('chainvote.receipt');
    $('#voteForm').reset();
    $('#receipt').textContent = '—';
    $('#card3').classList.add('locked');
    $('#checkBtn').disabled = true;
    [$('#voteMsg'), $('#recMsg')].forEach((el) => { el.className = ''; el.textContent = ''; });
  }

  $('#voteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault(); // IMPORTANT: prevents page reload

    const out = $('#voteMsg');
    const btn = $('#voteBtn');

    const selected = $('#voteForm input[name="cand"]:checked');

    if (!selected) {
      msg(out, 'bad', 'Please select a candidate.');
      return;
    }

    if (!cred) {
      msg(out, 'bad', 'Please obtain or import a valid credential first.');
      return;
    }

    if (receiptHash) {
      msg(out, 'warn', 'A vote has already been submitted with this credential.');
      return;
    }

    btn.disabled = true;
    msg(out, 'warn', 'Submitting your vote...');

    try {
      const result = await api('vote', {
        body: {
          candidate_id: selected.value,
          token: cred.token,
          signature: cred.signature
        }
      });

      if (!result.receipt) {
        throw new Error('Server did not return a vote receipt.');
      }

      const receipt = {
        election_id: info.election_id,
        hash: result.receipt,
        token: cred.token
      };

      store('chainvote.receipt', receipt);

      showReceipt(result.receipt, receipt.token);

      msg(
        out,
        'ok',
        'Vote submitted successfully. Your receipt is ready. Status: pending confirmation.'
      );

    } catch (err) {
      console.error('Vote submission failed:', err);
      msg(out, 'bad', err.message);
      btn.disabled = false;
    }
  });

  /* ---- step 3: check receipt ---- */
  $('#checkBtn').addEventListener('click', async () => {
    if (!receiptHash) return;

    const btn = $('#checkBtn');
    btn.disabled = true;

    try {
      const result = await api('tx/' + receiptHash);

      if (result.status === 'confirmed') {
        msg(
          $('#recMsg'),
          'ok',
          'Vote confirmed in block #' + result.block +
          '. Confirmations: ' + result.confirmations
        );
      } else if (result.status === 'pending') {
        msg(
          $('#recMsg'),
          'warn',
          'Your vote is waiting to be included in a block. This happens automatically within a few seconds, so check again shortly.'
        );
      } else {
        msg(
          $('#recMsg'),
          'bad',
          'Receipt not found. Please check the receipt again.'
        );
      }

    } catch (err) {
      msg($('#recMsg'), 'bad', err.message);
    }

    btn.disabled = false;
  });

  // Initialize election data when the page loads
  load().catch((err) => {
      console.error('Failed to initialize voting page:', err);

      msg(
          $('#authMsg'),
          'bad',
          'Unable to load election information: ' + err.message
      );

      $('#authBtn').disabled = true;
      $('#voteBtn').disabled = true;
  });
})();