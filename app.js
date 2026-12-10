// 직무레벨 위키 — 로그인·복호화·화면 (브라우저 WebCrypto만 사용, 외부 라이브러리 없음)
// 키는 메모리에만 둔다. 새로고침·창 닫기·30분 미사용 시 다시 로그인.
(() => {
  'use strict';
  const IDLE_MS = 30 * 60 * 1000;
  const $ = id => document.getElementById(id);
  const subtle = crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
  let SITE = null, S = null, idleT = null;  // S: {ring, pages:{id:{...,key}}, cache:{}}

  async function getJSON(u) { const r = await fetch(u, { cache: 'no-store' }); if (!r.ok) throw new Error(r.status); return r.json(); }
  async function getBin(u) { const r = await fetch(u, { cache: 'no-store' }); if (!r.ok) throw new Error(r.status); return new Uint8Array(await r.arrayBuffer()); }
  async function open(key, blob) {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12) }, key, blob.slice(12));
    return dec.decode(pt);
  }
  const aes = raw => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
  async function seal(key, obj) {  // AES-GCM 암호화 → base64 (iv 12바이트 + 암호문)
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj))));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return b64(out);
  }
  // 인사정보 반영 파일 위치: 사이트 salt + 이름의 해시 (이름이 드러나지 않음)
  async function rPath(name) { return `r/${hex(await subtle.digest('SHA-256', enc.encode(SITE.salt + '|' + name))).slice(0, 32)}.txt`; }
  async function getSealed(key, name) {
    const r = await fetch(await rPath(name), { cache: 'no-store' });
    if (!r.ok) return null;
    return JSON.parse(await open(key, unb64((await r.text()).trim())));
  }

  async function idFile(id) {
    const k = await subtle.importKey('raw', unb64(SITE.salt), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await subtle.sign('HMAC', k, enc.encode(id.trim().toLowerCase()))).slice(0, 32);
  }

  async function login(id, pw) {
    let f;
    try { f = await getJSON(`u/${await idFile(id)}.json`); } catch (e) { throw new Error('bad'); }
    const base = await subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
    const kek = await subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(f.s), iterations: f.i }, base,
      { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    let ring;
    try { ring = JSON.parse(await open(kek, unb64(f.c))); } catch (e) { throw new Error('bad'); }
    if (ring.exp && ring.exp < new Date().toISOString().slice(0, 10)) throw new Error('exp');
    const pages = {}, keys = {}, data = {};
    for (const u of ring.units) {
      const key = await aes(unb64(u.k));
      keys[u.n] = key;
      const man = JSON.parse(await open(key, await getBin(u.m)));
      for (const p of man.pages) pages[p.id] = { ...p, key };
      if (man.data && man.data.roster) data.roster = { f: man.data.roster, key };
    }
    S = { ring: { id: ring.id, name: ring.name, role: ring.role }, pages, keys, data, cache: {} };
  }

  // ---------- 화면
  function el(tag, attrs = {}, text) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    if (text != null) e.textContent = text;
    return e;
  }
  function link(p, text) { const a = el('a', { href: '#/' + p.id, 'data-p': p.id }, text || p.title); return a; }

  const JOB_CATS = ['개발', 'QA', '서비스기획', '디자인'];
  const SEC_NAME = { top: '', org: '조직별 보기', hire: '채용·수습', restricted: '채용팀·HRBP 전용' };
  function eyebrowOf(p) {
    if (p.group.startsWith('job:')) return '직무별 레벨 · ' + p.group.slice(4);
    if (p.group.startsWith('biz:')) return '조직별 보기 · ' + p.group.slice(4) + (p.sub ? ' · ' + p.sub : '');
    return SEC_NAME[p.group] || '';
  }

  function buildNav() {
    const nav = $('nav'); nav.textContent = '';
    const brand = el('div', { class: 'brand' }, '직무레벨 '); brand.append(el('b', {}, '위키'));
    nav.append(brand, el('div', { class: 'sub' }, '기술직군'));
    const q = el('input', { id: 'q', placeholder: '직무·팀 검색' }); nav.append(q);
    const ps = Object.values(S.pages).sort((a, b) => a.o - b.o);
    const grp = g => ps.filter(p => p.group === g);
    const sec = t => nav.append(el('div', { class: 'sec' }, t));
    // 펼침 그룹: 제목(화살표·개수) + 하위 링크
    const box = (title, n) => {
      const d = el('details'), s = el('summary'), k = el('div', { class: 'kids' });
      s.append(el('span', {}, title), el('span', { class: 'n' }, String(n)));
      d.append(s, k); nav.append(d); return k;
    };
    if (grp('top').length) { sec('시작하기'); grp('top').forEach(p => nav.append(link(p))); }
    const jobs = ps.filter(p => p.group.startsWith('job:'));
    if (jobs.length) {
      sec('직무별 레벨');
      for (const c of JOB_CATS) {
        const items = jobs.filter(p => p.group === 'job:' + c);
        if (!items.length) continue;
        const k = box(c, items.length); items.forEach(p => k.append(link(p)));
      }
    }
    const bizs = [...new Set(ps.filter(p => p.group.startsWith('biz:')).map(p => p.group.slice(4)))]
      .sort((a, b) => (SITE.biz.indexOf(a) + 99) % 99 - (SITE.biz.indexOf(b) + 99) % 99);
    if (grp('org').length || bizs.length) sec('조직별 보기');
    grp('org').forEach(p => nav.append(link(p, '전체 조직 목차')));
    for (const b of bizs) {
      const items = grp('biz:' + b), teams = items.filter(p => p.id.startsWith('team/'))
        .sort((x, y) => x.sub.localeCompare(y.sub, 'ko') || x.short.localeCompare(y.short, 'ko'));
      const k = box(b, teams.length);
      items.filter(p => p.id.startsWith('biz/')).forEach(p => k.append(link(p, '사업부 전체 보기')));
      let cur = null;
      for (const p of teams) {
        if (p.sub !== cur) { cur = p.sub; if (cur) k.append(el('div', { class: 'subl' }, cur)); }
        k.append(link(p, p.short || p.label));
      }
    }
    if (grp('hire').length) { sec('채용·수습'); grp('hire').forEach(p => nav.append(link(p))); }
    if (grp('restricted').length) { sec('채용팀·HRBP 전용'); grp('restricted').forEach(p => nav.append(link(p))); }
    q.addEventListener('input', () => {
      const v = q.value.trim();
      nav.querySelectorAll('a').forEach(a => { a.style.display = !v || a.textContent.includes(v) ? '' : 'none'; });
      nav.querySelectorAll('.subl').forEach(x => { x.style.display = v ? 'none' : ''; });
      nav.querySelectorAll('details').forEach(d => {
        d.open = v ? [...d.querySelectorAll('a')].some(a => a.style.display !== 'none') : !!d.querySelector('a.on');
      });
    });
    const who = $('who'); who.textContent = '';
    const out = el('button', { type: 'button' }, '로그아웃'); out.addEventListener('click', lock);
    who.append(el('span', { class: 'tag' }, '사내 전용 · 외부 전달 금지'), el('span', { class: 'me' }, `${S.ring.name || S.ring.id} (${S.ring.id})`), out);
    const wm = $('wm'); wm.textContent = '';
    const mark = `${S.ring.id} · ${new Date().toISOString().slice(0, 10)}`;
    for (let i = 0; i < 30; i++) wm.append(el('span', {}, mark));
  }

  async function route() {
    if (!S) return;
    const [id0, anc] = decodeURIComponent(location.hash.replace(/^#\/?/, '')).split('@');
    const id = id0 || (S.pages.home ? 'home' : (S.pages['m/home'] ? 'm/home' : Object.values(S.pages).sort((x, y) => x.o - y.o)[0].id));
    const view = $('view');
    const p = S.pages[id];
    document.querySelectorAll('#nav a').forEach(a => {
      const on = a.dataset.p === id; a.classList.toggle('on', on);
      if (on) { const d = a.closest('details'); if (d) d.open = true; }
    });
    if (!p) {
      view.textContent = '';
      view.append(el('h1', {}, '열람 권한이 없습니다'), el('p', { class: 'deny' }, '이 페이지는 현재 계정의 권한 범위 밖이거나 없는 페이지입니다. 필요하면 담당 HRBP에 요청하세요.'));
      document.title = '직무레벨 위키'; return;
    }
    try {
      if (!S.cache[id]) S.cache[id] = await open(p.key, await getBin(p.f));
      view.innerHTML = S.cache[id];  // 빌드에서 만든 HTML (스크립트 없음, CSP로 실행 차단)
      // 검색 가능한 목록(.filter): 검색창을 붙이고 입력한 글자가 든 항목만 남긴다
      view.querySelectorAll('.filter').forEach(fz => {
        const inp = el('input', { class: 'finput', type: 'search', placeholder: fz.dataset.ph || '검색' });
        fz.before(inp);
        inp.addEventListener('input', () => {
          const v = inp.value.trim();
          fz.querySelectorAll('details, .same').forEach(d => {
            const hit = !v || d.textContent.includes(v) || (d.closest('.fg')?.querySelector('h3')?.textContent || '').includes(v);
            d.style.display = hit ? '' : 'none'; if (d.tagName === 'DETAILS') d.open = !!v && hit;
          });
          fz.querySelectorAll('.fg').forEach(g => { g.style.display = [...g.querySelectorAll('details, .same')].some(d => d.style.display !== 'none') ? '' : 'none'; });
        });
      });
      // 인사정보 반영본이 있으면 팀 구성원표를 바꿔 끼운다 (팀 키로 암호화된 표)
      for (const box of view.querySelectorAll('.roster[data-t]')) {
        const key = S.keys['team:' + box.dataset.t];
        if (!key) continue;
        try { const o = await getSealed(key, box.dataset.t); if (o && o.html) box.innerHTML = o.html; } catch (e) { /* 반영본 없음·이전 키: 빌드 표 유지 */ }
      }
      const sync = view.querySelector('#hr-sync');
      if (sync) mountSync(sync);
      const eb = eyebrowOf(p);
      if (eb) view.prepend(el('div', { class: 'eyebrow' }, eb));
      view.querySelectorAll('a[href^="#/"]').forEach(a => {
        const t = decodeURIComponent(a.getAttribute('href').slice(2)).split('@')[0];
        if (!S.pages[t]) a.classList.add('nolink');
      });
      document.title = p.title + ' · 직무레벨 위키';
      const tg = anc && view.querySelector('#' + CSS.escape(anc));
      if (tg) tg.scrollIntoView(); else window.scrollTo(0, 0);
    } catch (e) {
      view.textContent = '페이지를 불러오지 못했습니다. 사이트가 갱신되었을 수 있으니 다시 로그인하세요.';
    }
  }

  // ---------- HRBP 페이지: 인사정보 CSV → 팀 구성원표 일괄 반영
  async function mountSync(box) {
    box.className = 'sync';
    const say = (t, cls) => { const d = el('div', { class: 'sync-msg' + (cls ? ' ' + cls : '') }, t); box.append(d); return d; };
    if (!S.data.roster) { say('이 계정에는 반영 권한이 없습니다.'); return; }
    if (!SITE.repo) { say('반영할 저장소가 설정되어 있지 않습니다. 정기 빌드 때 encrypt_site.mjs에 --repo를 지정하세요.'); return; }
    let M;
    try { M = S.master ||= JSON.parse(await open(S.data.roster.key, await getBin(S.data.roster.f))); }
    catch (e) { say('반영용 자료를 불러오지 못했습니다. 다시 로그인하세요.'); return; }
    const missKey = M.teams.filter(t => !S.keys['team:' + t.t]);
    if (missKey.length || !S.keys.hrbp) { say('모든 팀 페이지 권한이 있는 HRBP 계정에서만 반영할 수 있습니다.'); return; }
    let state = null;
    try { state = await getSealed(S.keys.hrbp, 'state'); } catch (e) { state = null; }
    const cur = el('div', { class: 'sync-now' });
    cur.textContent = state ? `현재 기준: ${state.at}에 반영한 ${state.file}` : `현재 기준: 정기 빌드 (${M.built})`;
    const file = el('input', { type: 'file', accept: '.csv,text/csv' });
    const pick = el('label', { class: 'sync-pick' }, '인사정보 파일(.csv) 선택 '); pick.append(file);
    const out = el('div', { class: 'sync-out' });
    box.append(cur, pick, out);
    let pending = null;

    file.addEventListener('change', async () => {
      out.textContent = ''; pending = null;
      const f = file.files[0]; if (!f) return;
      try {
        const buf = await f.arrayBuffer();
        let text; try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch (e) { text = new TextDecoder('euc-kr').decode(buf); }
        const { hr, unknown } = WikiRoster.hrFromRows(M, WikiRoster.parseCSV(text));
        text = null;
        const d = WikiRoster.diff(M, state ? state.hr : WikiRoster.baseline(M), hr);
        pending = { hr, name: f.name };
        showDiff(d, unknown, f.name);
      } catch (e) { out.append(el('div', { class: 'sync-msg bad' }, '파일을 읽지 못했습니다: ' + e.message)); }
    });

    function showDiff(d, unknown, name) {
      const sec = [['부서 이동', d.moved], ['새로 보이는 구성원 (입사 등)', d.joined], ['퇴사', d.left], ['휴직', d.leave], ['복직', d.back],
        ['직책 변경 (팀장·실장 등)', d.title], ['파일에 없는 사람 (퇴사 처리 확인)', d.missing]];
      const total = sec.reduce((n, [, xs]) => n + xs.length, 0);
      out.append(el('div', { class: 'sync-h' }, `${name}: 위키 팀과 관련된 변경 ${total}건`));
      const tb = el('table'), tbody = el('tbody');
      for (const [t, xs] of sec) { const tr = el('tr'); tr.append(el('td', {}, t), el('td', {}, xs.length + '명')); tbody.append(tr); }
      tb.append(tbody); const tw = el('div', { class: 'tw' }); tw.append(tb); out.append(tw);
      for (const [t, xs] of sec) {
        if (!xs.length) continue;
        const det = el('details'), sm = el('summary', {}, `${t} ${xs.length}명`), ul = el('ul');
        xs.forEach(x => ul.append(el('li', {}, x))); det.append(sm, ul); out.append(det);
      }
      const warn = [];
      if (unknown.length) warn.push(`경로를 모르는 조직 ${unknown.length}곳(${unknown.map(u => `${u.org} ${u.n}명`).join(', ')}): 이 조직 사람은 팀 페이지에 넣지 않습니다. 새 조직이면 정기 빌드 때 org_tree.json에 경로를 추가하세요.`);
      if (d.noPage.length) warn.push(`위키 페이지가 없는 팀으로 옮긴 레벨 보유자 ${d.noPage.length}명(${d.noPage.join(', ')}): 정기 빌드 때 그 팀 페이지가 생깁니다. 그 전까지는 어느 팀 표에도 나오지 않습니다.`);
      if (d.levelMoved) warn.push(`레벨 보유자 이동 ${d.levelMoved}명: 구성원표는 바로 바뀌지만, 매칭 현황·기대 레벨 비교·결원 기준 레벨은 정기 빌드 때 바뀝니다.`);
      if (d.title.length) warn.push('직책 변경이 있습니다: 팀장·실장 계정의 열람 범위는 정기 빌드 때 바뀝니다.');
      warn.forEach(w => out.append(el('div', { class: 'sync-msg warn' }, w)));
      if (!total && !warn.length) { out.append(el('div', { class: 'sync-msg' }, '바뀐 내용이 없습니다.')); }
      const tok = el('input', { type: 'password', placeholder: 'GitHub 토큰 (이 저장소 쓰기 권한)', autocomplete: 'off', class: 'sync-tok' });
      if (S.ghToken) tok.value = S.ghToken;
      const go = el('button', { type: 'button', class: 'sync-go' }, '사이트에 반영');
      const st = el('div', { class: 'sync-msg' });
      const row = el('div', { class: 'sync-row' }); row.append(tok, go);
      out.append(el('div', { class: 'sync-help' }, `토큰은 GitHub 설정 → Developer settings → Fine-grained tokens에서 저장소 ${SITE.repo}만 선택하고 Contents 읽기·쓰기 권한으로 만듭니다. 토큰은 저장하지 않고 로그인한 동안만 기억합니다.`), row, st);
      go.addEventListener('click', async () => {
        if (!pending) return;
        const token = tok.value.trim(); if (!token) { st.textContent = '토큰을 넣으세요.'; return; }
        go.disabled = true; st.className = 'sync-msg'; st.textContent = '표를 만들고 암호화하는 중…';
        try {
          const at = new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16).replace('T', ' ');
          const { html } = WikiRoster.render(M, pending.hr);
          const files = [];
          for (const t of M.teams) files.push({ path: await rPath(t.t), content: await seal(S.keys['team:' + t.t], { at, html: html[t.t] }) });
          files.push({ path: await rPath('state'), content: await seal(S.keys.hrbp, { at, file: pending.name, hr: pending.hr }) });
          st.textContent = `저장소에 올리는 중… (파일 ${files.length}개)`;
          await ghCommit(token, files, `인사정보 반영 ${at}`);
          S.ghToken = token;
          state = { at, file: pending.name, hr: pending.hr };
          cur.textContent = `현재 기준: ${at}에 반영한 ${pending.name}`;
          st.className = 'sync-msg ok';
          st.textContent = '반영했습니다. 1~2분 뒤 사이트에 보입니다(GitHub Pages 갱신 시간). 팀 페이지를 다시 열어 확인하세요.';
        } catch (e) {
          st.className = 'sync-msg bad'; st.textContent = '반영하지 못했습니다: ' + e.message;
        } finally { go.disabled = false; }
      });
    }
  }

  // 이력 없는 커밋 1개로 배포 브랜치를 덮어쓴다 (deploy.sh와 같은 방식: 옛 암호문이 이력에 남지 않음)
  async function ghCommit(token, files, message) {
    const api = async (method, p, body) => {
      const r = await fetch(`https://api.github.com/repos/${SITE.repo}${p}`, {
        method, headers: { Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
        body: body ? JSON.stringify(body) : undefined });
      if (!r.ok) {
        const why = { 401: '토큰이 틀렸거나 만료됨', 403: '토큰에 이 저장소 쓰기 권한이 없음', 404: '저장소를 찾지 못함(토큰 권한 확인)', 422: '저장소가 요청을 거부함' }[r.status] || '';
        throw new Error(`GitHub ${r.status} ${why}`);
      }
      return r.json();
    };
    const br = SITE.branch || 'main';
    const ref = await api('GET', `/git/ref/heads/${br}`);
    const head = await api('GET', `/git/commits/${ref.object.sha}`);
    const tree = await api('POST', '/git/trees', { base_tree: head.tree.sha, tree: files.map(f => ({ path: f.path, mode: '100644', type: 'blob', content: f.content })) });
    const c = await api('POST', '/git/commits', { message, tree: tree.sha, parents: [] });
    await api('PATCH', `/git/refs/heads/${br}`, { sha: c.sha, force: true });
  }

  function lock() {
    S = null; $('view').textContent = ''; $('nav').textContent = ''; $('wm').textContent = '';
    $('app').hidden = true; $('login').hidden = false; $('upw').value = '';
    history.replaceState(null, '', location.pathname);
  }
  function poke() { clearTimeout(idleT); idleT = setTimeout(() => { if (S) { lock(); $('msg').textContent = '30분 동안 사용하지 않아 로그아웃했습니다.'; } }, IDLE_MS); }

  async function doLogin(id, pw) {
    $('go').disabled = true; $('msg').textContent = '확인 중…';
    try {
      await login(id, pw);
      $('msg').textContent = ''; $('upw').value = '';
      $('login').hidden = true; $('app').hidden = false;
      buildNav(); poke(); await route();
    } catch (e) {
      $('msg').textContent = e.message === 'exp' ? '사용 기간이 끝난 계정입니다. 담당 HRBP에 문의하세요.' : '아이디 또는 비밀번호가 맞지 않습니다.';
    } finally { $('go').disabled = false; }
  }

  async function init() {
    SITE = await getJSON('site.json');
    // 배포 직후 브라우저에 남은 이전 화면 코드가 새 데이터와 섞이지 않게: 버전이 다르면 한 번 새로 불러온다
    if (SITE.v && SITE.v !== 'mxh9mnol' && !sessionStorage.getItem('rl' + SITE.v)) {
      sessionStorage.setItem('rl' + SITE.v, '1'); location.replace(location.pathname + '?v=' + SITE.v + location.hash); return;
    }
    $('lf').addEventListener('submit', e => { e.preventDefault(); doLogin($('uid').value, $('upw').value); });
    window.addEventListener('hashchange', route);
    ['click', 'keydown', 'scroll', 'mousemove'].forEach(t => window.addEventListener(t, poke, { passive: true }));
    // 로컬 테스트 빌드 전용 자동 로그인 (배포본은 test=false)
    if (SITE.test && location.hash.startsWith('#t=')) {
      const [i, ...pw] = decodeURIComponent(location.hash.slice(3)).split(':');
      const target = new URLSearchParams(location.search).get('p');
      history.replaceState(null, '', location.pathname + (target ? '#/' + target : ''));
      await doLogin(i, pw.join(':'));
    }
  }
  init();
})();
