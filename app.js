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
  let LAST = null;     // 마지막 로그인의 {id, k(비밀번호에서 만든 키)} — 자동 로그인 저장용, 메모리에만
  let DB = null;       // 아티팩트판 Claude 저장 공간 (반영 요청 보내기)
  let REMEMBER = null; // 아티팩트판: Claude 계정 본인만 읽는 저장 칸 (HR 팀 플랜 구성원만 쓸 수 있음)
  let dbSet; const DBP = new Promise(r => { dbSet = r; });  // 저장 공간 준비 (없으면 null)
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  // 파일 받기: 일시 오류(429·5xx·네트워크)는 잠시 뒤 다시 시도. 404는 바로 실패
  async function fetchR(u) {
    let last;
    for (let i = 0; i < 4; i++) {
      try { const r = await fetch(u, { cache: 'no-store' }); if (r.ok) return r; last = new Error(String(r.status)); if (r.status === 404) break; }
      catch (e) { last = e; }
      await sleep([400, 1200, 2500][i] || 0);
    }
    const e = new Error('load'); e.cause = last; e.url = u; throw e;
  }
  async function getJSON(u) { return (await fetchR(u)).json(); }
  async function getBin(u) {  // .txt = base64 텍스트(아티팩트판), 그 밖은 이진
    const r = await fetchR(u);
    return u.endsWith('.txt') ? unb64((await r.text()).trim()) : new Uint8Array(await r.arrayBuffer());
  }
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

  // kekB64를 주면 비밀번호 대신 저장해 둔 키로 연다 (아티팩트판 자동 로그인)
  // 아티팩트판: HRBP 화면에서 '바로 반영'한 계정은 저장 공간 acct/<아이디 해시>에 있다 (다음 게시 때 사이트 파일로 옮겨짐)
  //   c(키꾸러미)가 있으면 그것으로 열고, rev면 거부, x가 있으면 만료일을 그것으로 본다.
  //   저장 공간은 Claude에 로그인한 사람만 읽을 수 있어서, 로그인 안 한 사람에게는 게시 뒤부터 반영된다.
  async function login(id, pw, kekB64) {
    const fid = await idFile(id);
    let f = null, d = null;
    try { f = await getJSON(`u/${fid}.json`); } catch (e) { if (!(e.cause && e.cause.message === '404')) throw e; /* 404: 아직 게시 전 계정 */ }
    if (SITE.artifact) {
      const db = await Promise.race([DBP, sleep(f ? 2500 : 8000).then(() => null)]);
      if (db) try { const sn = await db.collection('acct').doc(fid).get(); if (sn.exists) d = sn.data(); } catch (e) { /* 읽기 실패: 사이트 파일만 */ }
    }
    if (d && d.rev) throw new Error('bad');
    if (d && d.c) f = { s: d.s, i: d.i, c: d.c };
    if (!f) throw new Error('bad');
    let bits;
    if (kekB64) bits = unb64(kekB64);
    else {
      const base = await subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
      bits = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(f.s), iterations: f.i }, base, 256));
    }
    const kek = await subtle.importKey('raw', bits, 'AES-GCM', false, ['decrypt']);
    LAST = { id: id.trim().toLowerCase(), k: b64(bits) };
    let ring;
    try { ring = JSON.parse(await open(kek, unb64(f.c))); } catch (e) { throw new Error('bad'); }
    const exp = d && typeof d.x === 'string' ? d.x : ring.exp;
    if (exp && exp < new Date().toISOString().slice(0, 10)) throw new Error('exp');
    const pages = {}, keys = {}, data = {};
    const mans = new Array(ring.units.length);  // 단위 목록을 4개씩 나눠 받음 (단위가 많은 HRBP·채용팀·본부장 계정)
    for (let i = 0; i < ring.units.length; i += 4)
      await Promise.all(ring.units.slice(i, i + 4).map(async (u, j) => { const key = await aes(unb64(u.k)); mans[i + j] = { key, man: JSON.parse(await open(key, await getBin(u.m))) }; }));
    for (let x = 0; x < ring.units.length; x++) {
      const u = ring.units[x], { key, man } = mans[x];
      keys[u.n] = key;
      for (const p of man.pages) pages[p.id] = { ...p, key };
      if (man.data && man.data.roster) data.roster = { f: man.data.roster, key };
      if (man.data && man.data.months) data.hist = { months: man.data.months, key };
      if (man.data && man.data.req) data.req = man.data.req;
      if (man.data && man.data.acct) data.acct = { f: man.data.acct, key };
      if (man.data && man.data.mail) data.mail = { f: man.data.mail, key };
      if (man.data && man.data.kr) data.kr = { f: man.data.kr, key };
      if (man.data && man.data.rk) data.rk = man.data.rk;  // GitHub판 HRBP: 채용팀용 팀 열쇠 (인사정보 반영 때 채용팀용 표도 올림)
    }
    S = { ring: { id: ring.id, name: ring.name, role: ring.role }, pages, keys, data, cache: {},
          hist: data.hist && data.hist.months.length ? data.hist : null, month: '', mcache: {} };
  }

  // ---------- 화면
  function el(tag, attrs = {}, text) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    if (text != null) e.textContent = text;
    return e;
  }
  // 주소 해시: GitHub판 #/team/cc-1@prob · 아티팩트판 #team--cc-1---prob (아티팩트는 영문·숫자·하이픈만 허용)
  function toHash(id, anc) {
    if (!SITE.artifact) return '#/' + id + (anc ? '@' + anc : '');
    return '#' + id.replace(/\//g, '--') + (anc ? '---' + anc : '');
  }
  function fromHash() {
    const h = decodeURIComponent(location.hash.replace(/^#/, ''));
    if (h.startsWith('/') || !SITE.artifact) return h.replace(/^\//, '').split('@');
    const [a, anc] = h.split('---');
    return [a.replace(/--/g, '/'), anc];
  }
  function fixLinks(root) {  // 본문 링크 #/id@anc → 이 판의 해시 형식, 권한 밖이면 회색
    root.querySelectorAll('a[href^="#/"]').forEach(a => {
      const [t, anc] = decodeURIComponent(a.getAttribute('href').slice(2)).split('@');
      if (SITE.artifact) a.setAttribute('href', toHash(t, anc));
      if (!S.pages[t]) a.classList.add('nolink');
    });
  }
  function link(p, text) { const a = el('a', { href: toHash(p.id), 'data-p': p.id }, text || p.title); return a; }

  const JOB_CATS = ['개발', 'QA', '서비스기획', '디자인'];
  const SEC_NAME = { top: '', org: '조직별 보기', hire: '채용·수습', restricted: '채용팀·HRBP 전용', hrbp: 'HRBP 전용' };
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
    if (grp('hrbp').length) { sec('HRBP 전용'); grp('hrbp').forEach(p => nav.append(link(p))); }
    q.addEventListener('input', () => {
      const v = q.value.trim();
      nav.querySelectorAll('a').forEach(a => { a.style.display = !v || a.textContent.includes(v) ? '' : 'none'; });
      nav.querySelectorAll('.subl').forEach(x => { x.style.display = v ? 'none' : ''; });
      nav.querySelectorAll('details').forEach(d => {
        d.open = v ? [...d.querySelectorAll('a')].some(a => a.style.display !== 'none') : !!d.querySelector('a.on');
      });
    });
    const who = $('who'); who.textContent = '';
    const out = el('button', { type: 'button' }, S.guest ? '처음 화면으로' : '로그아웃');
    out.addEventListener('click', async () => { if (!S.guest) await forget(); lock(); });
    who.append(el('span', { class: 'tag' }, '사내 전용 · 외부 전달 금지'), el('span', { class: 'me' }, S.guest ? '구성원용' : `${S.ring.name || S.ring.id} (${S.ring.id})`), out);
    const wm = $('wm'); wm.textContent = '';
    const mark = `${S.guest ? '구성원용' : S.ring.id} · ${new Date().toISOString().slice(0, 10)}`;
    for (let i = 0; i < 30; i++) wm.append(el('span', {}, mark));
  }

  async function route() {
    if (!S) return;
    const [id0, anc] = fromHash();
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
          const terms = inp.value.trim().split(/\s+/).filter(Boolean);
          const has = t => terms.every(w => t.includes(w));
          fz.querySelectorAll('details, .same').forEach(d => {
            const head = (d.closest('.fg')?.querySelector('h3')?.textContent || '') + ' ' + (d.querySelector('summary')?.textContent || '');
            const rows = d.querySelectorAll('tbody tr');
            let hit = true;
            if (rows.length) {  // 표: 맞는 행만 남김 (직무·팀 이름으로 찾으면 그 묶음 전체)
              let n = 0;
              rows.forEach(r => { const ok = !terms.length || has(head + ' ' + r.textContent); r.style.display = ok ? '' : 'none'; if (ok) n++; });
              hit = n > 0;
            } else hit = !terms.length || has(head + ' ' + d.textContent);
            d.style.display = hit ? '' : 'none'; if (d.tagName === 'DETAILS') d.open = !!terms.length && hit;
          });
          fz.querySelectorAll('.fg').forEach(g => { g.style.display = [...g.querySelectorAll('details, .same')].some(d => d.style.display !== 'none') ? '' : 'none'; });
        });
      });
      // 인사정보 반영본이 있으면 팀 구성원표를 바꿔 끼운다 (팀 키로 암호화된 표)
      if (!SITE.artifact) for (const box of view.querySelectorAll('.roster[data-t]')) {
        const t = box.dataset.t, rkey = S.keys['team:' + t] ? null : S.keys['teamr:' + t];  // 채용팀은 기대 레벨 없는 표(r:팀)
        const key = S.keys['team:' + t] || rkey;
        if (!key) continue;
        try { const o = await getSealed(key, rkey ? 'r:' + t : t); if (o && o.html) box.innerHTML = o.html; } catch (e) { /* 반영본 없음·이전 키: 빌드 표 유지 */ }
      }
      const sync = view.querySelector('#hr-sync');
      if (sync) mountSync(sync);
      if (sync && SITE.artifact && S.data.acct) mountAccounts(sync);
      if (S.hist && (id === 'match' || view.querySelector('.roster[data-t]'))) mountHistory(view, id);
      fillTeamLists(view);
      const eb = eyebrowOf(p);
      if (eb) view.prepend(el('div', { class: 'eyebrow' }, eb));
      fixLinks(view);
      document.title = p.title + ' · 직무레벨 위키';
      const tg = anc && view.querySelector('#' + CSS.escape(anc));
      if (tg) tg.scrollIntoView(); else window.scrollTo(0, 0);
    } catch (e) {
      view.textContent = '페이지를 불러오지 못했습니다. 사이트가 갱신되었을 수 있으니 다시 로그인하세요.';
    }
  }

  // 채용팀용 구성원표: 기대 레벨 열을 뺀다 (build_wiki.py strip_expected와 같은 규칙)
  function stripExpected(h) {
    return (h || '').replace('<th>기대 레벨</th>', '').replace(/<td>(?:<span class="exp">[^<]*<\/span>|-)<\/td><\/tr>/g, '</tr>');
  }

  // ---------- 팀 목록 (직무 페이지 '이 직무가 있는 팀', 조직 목차): 공통 페이지에는 목록이 없고,
  //            이 계정이 열 수 있는 팀 페이지 정보로만 만든다 → 리더에게는 본인 산하 팀만 보임
  function myTeams() {
    const bo = b => { const i = (SITE.biz || []).indexOf(b); return i < 0 ? 99 : i; };
    return Object.values(S.pages).filter(p => p.org).sort((a, b) => bo(a.org.biz) - bo(b.org.biz)
      || a.org.hq.localeCompare(b.org.hq, 'ko') || a.org.sil.localeCompare(b.org.sil, 'ko') || a.org.team.localeCompare(b.org.team, 'ko'));
  }
  function fillTeamLists(view) {
    const all = !!S.keys.match;  // 채용팀·HRBP = 전체 팀
    const note = () => el('div', { class: 'note' }, '현재 계정으로 볼 수 있는 팀만 표시합니다.');
    view.querySelectorAll('.tl[data-job]').forEach(box => {
      const ts = myTeams().filter(p => p.org.js.includes(box.dataset.job));
      box.textContent = '';
      if (!ts.length) { box.append(el('p', { class: 'deny' }, all ? '이 직무가 있는 팀이 없습니다.' : '현재 계정으로 볼 수 있는 팀 중 이 직무가 있는 팀은 없습니다.')); return; }
      const ul = el('ul');
      ts.forEach(p => { const li = el('li'); li.append(el('a', { href: '#/' + p.id }, p.title)); ul.append(li); });
      box.append(ul);
      if (!all) box.append(note());
    });
    view.querySelectorAll('.orgt').forEach(box => {
      const ts = myTeams();
      box.textContent = '';
      if (!all) box.append(note());
      if (!ts.length) { box.append(el('p', { class: 'deny' }, '현재 계정으로 볼 수 있는 팀이 없습니다.')); return; }
      const tw = el('div', { class: 'tw' }), t = el('table'), hd = el('tr'), tb = el('tbody');
      ['사업부', '본부', '실', '팀', '직무'].forEach(h => hd.append(el('th', {}, h)));
      const th = el('thead'); th.append(hd); t.append(th, tb); tw.append(t); box.append(tw);
      for (const p of ts) {
        const tr = el('tr'), a = el('a', { href: '#/' + p.id }, p.org.team), td = el('td');
        td.append(a);
        tr.append(el('td', {}, p.org.biz), el('td', {}, p.org.hq), el('td', {}, p.org.sil), td, el('td', {}, p.org.jobs.join(', ')));
        tb.append(tr);
      }
    });
  }

  // ---------- 기준일 보기 (월별 스냅숏, history 키가 있는 계정 = HRBP·채용팀만)
  const ymd = s => s.replace(/-/g, '.');
  async function monthData(m) {
    const x = S.hist.months.find(v => v.month === m);
    if (!x) return null;
    return S.mcache[m] ||= JSON.parse(await open(S.hist.key, await getBin(x.f)));
  }
  function mountHistory(view, id) {
    const bar = el('div', { class: 'hbar' });
    const sel = el('select', { 'aria-label': '기준일' });
    sel.append(el('option', { value: '' }, `최신 (자료 기준 ${ymd(SITE.built)})`));
    [...S.hist.months].reverse().forEach(v => sel.append(el('option', { value: v.month }, `${ymd(v.month)} 기준`)));
    const lab = el('label', {}, '기준일 '); lab.append(sel);
    bar.append(lab, el('span', { class: 'hnote' }, '지난 기준일 보기는 HRBP·채용팀 계정에만 보입니다.'));
    const out = el('div', { class: 'hout' });
    let target, original;
    if (id === 'match') {  // 제목 아래 본문 전체를 바꿔 끼운다
      const h1 = view.querySelector('h1');
      target = el('div');
      while (h1.nextSibling) target.append(h1.nextSibling);
      h1.after(bar, out, target);
    } else {
      target = view.querySelector('.roster[data-t]');
      target.before(bar, out);
    }
    original = target.innerHTML;
    const show = async m => {
      S.month = m; out.textContent = '';
      if (!m) { target.innerHTML = original; fixLinks(target); return; }
      let d;
      try { d = await monthData(m); } catch (e) { out.append(el('div', { class: 'sync-msg bad' }, '이 기준일 자료를 열지 못했습니다. 다시 로그인하세요.')); return; }
      if (!d) { out.append(el('div', { class: 'sync-msg' }, '이 기준일 자료가 없습니다.')); sel.value = ''; S.month = ''; return; }
      const info = el('div', { class: 'sync-msg warn' }, `${ymd(m)} 기준 화면입니다 (자료 기준 ${ymd(d.built)}${d.source ? ' · ' + d.source : ''}). 현재 구성원과 다를 수 있습니다.`);
      out.append(info);
      if (id === 'match') {
        target.innerHTML = d.match.replace(/^<h1[^>]*>[\s\S]*?<\/h1>\s*/, '');
      } else {
        const t = target.dataset.t, row = d.teams[t];
        target.innerHTML = row ? row.html : '<p class="deny">이 기준일에는 이 팀 페이지가 없었습니다.</p>';
        const df = d.diff[t];
        if (d.prev) {
          const box = el('div', { class: 'hdiff' });
          if (!df) box.append(el('div', {}, `${ymd(d.prev)} 대비 변동 없음`));
          else {
            box.append(el('div', { class: 'hh' }, `${ymd(d.prev)} 대비 변동`));
            for (const [k, name] of [['add', '새로 보임 (입사·전입·매칭)'], ['del', '빠짐 (퇴사·전출)'], ['lv', '레벨 변경']]) {
              if (!df[k].length) continue;
              const ul = el('ul'); df[k].forEach(x => ul.append(el('li', {}, x)));
              box.append(el('div', { class: 'hk' }, `${name} ${df[k].length}명`), ul);
            }
          }
          out.append(box);
        }
      }
      fixLinks(target);
    };
    sel.addEventListener('change', () => show(sel.value));
    if (S.month && S.hist.months.some(v => v.month === S.month)) { sel.value = S.month; show(S.month); }
  }

  // ---------- HRBP 페이지(아티팩트판): 계정 관리
  // 추가·재발급·만료일·이름 변경·회수는 이 화면이 바로 처리한다. 새 비밀번호와 키꾸러미를 브라우저에서 만들어
  // 저장 공간 acct/<아이디 해시>에 넣으면, Claude에 로그인해 여는 사람은 그 자리에서 쓸 수 있다.
  // 새 비밀번호는 메일 공개키로 잠가 두므로 화면·저장 공간 어디에도 평문이 없다 (HRBP PC의 개인키로만 풀림).
  // Claude Code가 "계정 게시해 줘"를 받으면 이것을 대장·사이트 파일로 옮긴다 (로그인 안 한 사람용 + 회수 완전 반영).
  const EMAIL = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;
  const PRESET = { 'HRBP': 'biz:* team:* match hrbp history', '채용팀': 'biz:* teamr:* match history', '구성원': 'member' };
  const PWCH = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  function genPw() {  // 빌드와 같은 형식: 4글자 x 4묶음, 헷갈리는 글자 제외
    const out = [];
    for (let g = 0; g < 4; g++) { let s = ''; while (s.length < 4) { const b = crypto.getRandomValues(new Uint8Array(1))[0]; if (b < 220) s += PWCH[b % 55]; } out.push(s); }
    return out.join('-');
  }
  async function krLoad() {  // 계정 열쇠 (HRBP 키로만 열림): 모든 단위 키 + 리더 범위 + 메일 공개키
    if (S.kr) return S.kr;
    if (!S.data.kr) return null;
    const kr = JSON.parse(await open(S.data.kr.key, await getBin(S.data.kr.f)));
    kr.pubKey = await subtle.importKey('spki', unb64(kr.pub), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    S.kr = kr; return kr;
  }
  function unitsFor(kr, scope) {  // encrypt_site.mjs expand()와 같은 규칙. 화면에서 못 푸는 범위면 null
    const out = new Set(scope.trim() === 'member' ? [] : ['all']);
    for (const t of scope.split(/[;\s]+/).filter(Boolean)) {
      if (t === 'all') continue;
      if (t === 'biz:*') Object.keys(kr.units).filter(u => u.startsWith('biz:')).forEach(u => out.add(u));
      else if (t === 'team:*') Object.keys(kr.units).filter(u => u.startsWith('team:')).forEach(u => out.add(u));
      else if (t === 'teamr:*') Object.keys(kr.units).filter(u => u.startsWith('teamr:')).forEach(u => out.add(u));
      else if (t.startsWith('leader:')) { const L = kr.leaders[t.slice(7)]; if (!L || L.title === '파트장') return null; L.acl.forEach(a => out.add(a)); }
      else if (kr.units[t]) out.add(t);
      else return null;
    }
    return [...out].filter(u => kr.units[u]);
  }
  async function mkBundle(kr, a, pw) {
    const us = unitsFor(kr, a.scope || ''); if (!us) return null;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const base = await subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: kr.iter }, base, 256));
    const ring = { id: a.id, name: a.name, role: a.role, exp: a.expires || '', built: kr.built, units: us.map(n => ({ n, k: kr.units[n].k, m: kr.units[n].m })) };
    const c = await seal(await aes(bits), ring);
    const p = b64(new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, kr.pubKey, enc.encode(pw))));
    return { s: b64(salt), i: kr.iter, c, p };
  }
  async function loadPending(db, reqKey) {  // 아직 게시 전인 화면 반영분: 아이디 → {fid, d, st}
    const P = new Map(); if (!db || !reqKey) return P;
    const q = await db.collection('acct').get();
    for (const sn of q.docs) {
      try { const d = sn.data(), st = JSON.parse(await open(reqKey, unb64(d.m))); P.set(st.id, { fid: sn.id, d, st }); } catch (e) { /* 다른 키로 만든 문서 */ }
    }
    return P;
  }
  const nowText = () => new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16).replace('T', ' ');

  async function mountAccounts(sync, note) {
    let A;
    try { A = JSON.parse(await open(S.data.acct.key, await getBin(S.data.acct.f))); } catch (e) { return; }
    const reqKey = S.data.req ? await aes(unb64(S.data.req)) : null;
    const db = await Promise.race([DBP, sleep(8000).then(() => null)]);
    let P = new Map(), pendErr = '';
    try { P = await Promise.race([loadPending(db, reqKey), sleep(10000).then(() => { throw new Error('시간 초과'); })]); }
    catch (e) { pendErr = '바로 반영한 계정 목록을 읽지 못했습니다 (' + (e.message || e) + '). 새로 고침 후 다시 열어 보세요.'; }
    document.querySelectorAll('section.acct').forEach(x => x.remove());
    const today = new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10);
    const yr = new Date(); yr.setFullYear(yr.getFullYear() + 1);
    const nextYear = new Date(yr - yr.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
    let h = sync; while (h && h.tagName !== 'H2') h = h.previousElementSibling;
    const sec = el('section', { class: 'acct' });
    sec.append(el('h2', { id: 'acct' }, '계정 관리'),
      el('p', {}, '추가·만료일 변경·비밀번호 재발급·회수를 표시하고 "바로 반영"을 누르면 그 자리에서 적용됩니다. Claude에 로그인해 여는 사람은 즉시 쓸 수 있고, Claude에 로그인하지 않고 여는 리더·구성원에게는 Claude Code에 "계정 게시해 줘"라고 한 뒤(1~2분)부터 적용됩니다. 회수도 게시해야 이미 열어 본 사람의 열쇠까지 무효가 됩니다.'));
    (h || sync).before(sec);
    // 화면 반영분을 합친 현재 계정
    const list = A.list.map(a => ({ ...a }));
    for (const [id, x] of P) {
      const i = list.findIndex(a => a.id === id);
      if (x.st.rev) { if (i >= 0) list[i].pend = 'rev'; continue; }
      const v = { id, name: x.st.name, role: x.st.role, scope: x.st.scope, expires: x.st.expires || '', pend: i < 0 ? 'new' : 'chg' };
      if (i < 0) list.push(v); else list[i] = { ...list[i], ...v };
    }
    const scopeText = a => {
      if (a.scope.startsWith('leader:')) { const L = A.leaders[a.scope.slice(7)]; return L ? `${L.org} ${L.title} (팀 ${L.n}개)` : `${a.scope.slice(7)}: 최신 인사정보에 직책자로 없음`; }
      const hit = Object.entries(PRESET).find(([, v]) => v === a.scope.trim());
      return hit ? hit[0] + ' 범위' : a.scope;
    };
    const rows = [];
    const tb = el('table', { class: 'acct-t' }), thead = el('thead'), htr = el('tr'), tbody = el('tbody');
    ['아이디', '이름', '역할', '열람 범위', '만료일', '비밀번호 재발급', '회수', '비밀번호 공유'].forEach(t => htr.append(el('th', {}, t)));
    thead.append(htr); tb.append(thead, tbody);
    const PEND = { new: '새 계정 · 게시 대기', chg: '바뀜 · 게시 대기', rev: '회수함 · 게시 대기' };
    for (const a of list) {
      const tr = el('tr');
      const exp = el('input', { type: 'date', value: a.expires });
      const rs = el('input', { type: 'checkbox' }), rv = el('input', { type: 'checkbox' });
      if (a.id === S.ring.id) { rv.disabled = true; rv.title = '지금 로그인한 계정은 회수할 수 없습니다'; }
      rv.addEventListener('change', () => tr.classList.toggle('acct-del', rv.checked));
      const td = (x, cls) => { const c = el('td', cls ? { class: cls } : {}); if (typeof x === 'string') c.textContent = x; else c.append(x); return c; };
      const idc = td(a.id);
      if (a.pend) idc.append(el('span', { class: 'acct-pend' }, PEND[a.pend]));
      if (a.pend === 'rev') { tr.classList.add('acct-del'); [exp, rs, rv].forEach(x => { x.disabled = true; }); }
      tr.append(idc, td(a.name), td(a.role), td(scopeText(a), 'acct-sc'),
        td(exp, a.expires && a.expires < today ? 'acct-x' : ''), td(rs), td(rv));
      const mc = el('td', { class: 'acct-mail' }); tr.append(mc);
      tbody.append(tr); rows.push({ a, exp, rs, rv, mc, tr });
    }
    const tw = el('div', { class: 'tw acct-tw' }); tw.append(tb);
    const nPend = [...P.values()].length;
    // 계정 검색: 아이디·이름·역할·열람 범위·만료일·발송 상태. 띄어쓰기로 여러 단어(모두 포함)
    const sbar = el('div', { class: 'acct-sbar' });
    const sq = el('input', { type: 'search', class: 'finput', placeholder: '계정 검색 (이름, 아이디, 역할, 조직, 만료일, 보냄·발송 요청…)' });
    const sn = el('span', { class: 'acct-sn' });
    sbar.append(sq, sn);
    const filt = () => {
      const terms = sq.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      let n = 0;
      for (const r of rows) {
        const hay = [r.a.id, r.a.name, r.a.role, r.a.scope, r.exp.value, r.tr.querySelector('.acct-sc')?.textContent, r.mc.textContent, r.a.pend ? PEND[r.a.pend] : ''].join(' ').toLowerCase();
        const on = terms.every(t => hay.includes(t));
        r.tr.style.display = on ? '' : 'none'; if (on) n++;
      }
      sn.textContent = terms.length ? `${n}개 보임 / 전체 ${rows.length}개` : `전체 ${rows.length}개`;
    };
    sq.addEventListener('input', filt);
    sec.append(el('div', { class: 'sync-h' }, `현재 계정 ${list.filter(a => a.pend !== 'rev').length}개 (게시 ${A.built}` + (nPend ? ` · 바로 반영 후 게시 대기 ${nPend}건)` : ')')), sbar, tw);
    setTimeout(filt, 0);
    if (pendErr) sec.append(el('div', { class: 'sync-msg bad' }, pendErr));
    // 추가
    const adds = [];
    const fm = el('div', { class: 'acct-add' });
    const iId = el('input', { type: 'email', placeholder: '회사 이메일', autocomplete: 'off' });
    const iName = el('input', { type: 'text', placeholder: '이름 (예: 홍길동)', maxlength: '40', autocomplete: 'off' });
    const iRole = el('select');
    ['리더 (본부장·실장·팀장)', 'HRBP', '채용팀', '구성원'].forEach(r => iRole.append(el('option', { value: r }, r)));
    const iHr = el('input', { type: 'text', placeholder: '인사정보상 이름 (동명이인이면 A·B 포함)', maxlength: '40', autocomplete: 'off' });
    const iExp = el('input', { type: 'date', value: nextYear });
    const addBtn = el('button', { type: 'button', class: 'sync-go' }, '추가 목록에 넣기');
    const hint = el('div', { class: 'sync-msg' });
    const ul = el('ul', { class: 'acct-new' });
    const lab = (t, x) => { const l = el('label'); l.append(t + ' ', x); return l; };
    fm.append(lab('아이디', iId), lab('이름', iName), lab('역할', iRole), lab('인사정보 이름', iHr), lab('만료일', iExp), addBtn);
    sec.append(el('div', { class: 'sync-h' }, '계정 추가'), fm, hint, ul);
    const syncRole = () => { iHr.parentElement.style.display = iRole.value.startsWith('리더') ? '' : 'none'; };
    iRole.addEventListener('change', syncRole); syncRole();
    const preview = () => {
      if (!iRole.value.startsWith('리더')) { hint.textContent = ''; return; }
      const n = (iHr.value || iName.value).trim(), L = A.leaders[n];
      hint.className = 'sync-msg' + (n && (!L || L.title === '파트장') ? ' bad' : '');
      hint.textContent = !n ? '' : !L ? `${n}: 최신 인사정보에 본부장·실장·팀장으로 없습니다.`
        : L.title === '파트장' ? `${n}: 파트장은 파트원 정보를 볼 권한이 없어 리더 계정을 만들 수 없습니다.` : `${n}: ${L.org} ${L.title} → 팀 페이지 ${L.n}개를 봅니다.`;
    };
    [iHr, iName, iRole].forEach(x => x.addEventListener('input', preview));
    const drawAdds = () => {
      ul.textContent = '';
      adds.forEach((x, i) => {
        const li = el('li', {}, `${x.id} · ${x.name} · ${x.role} · ${x.label} · 만료 ${x.expires || '없음'} `);
        const del = el('button', { type: 'button', class: 'acct-rm' }, '빼기');
        del.addEventListener('click', () => { adds.splice(i, 1); drawAdds(); });
        li.append(del); ul.append(li);
      });
    };
    addBtn.addEventListener('click', () => {
      const id = iId.value.trim().toLowerCase(), name = iName.value.trim().replace(/[\r\n,]/g, ' ');
      const bad = t => { hint.className = 'sync-msg bad'; hint.textContent = t; };
      if (!EMAIL.test(id)) return bad('아이디는 회사 이메일 형식으로 넣으세요.');
      if (list.some(a => a.id === id && a.pend !== 'rev') || adds.some(a => a.id === id)) return bad(`${id}는 이미 있는 아이디입니다. 위 표에서 만료일·재발급을 바꾸세요.`);
      if (!name) return bad('이름을 넣으세요.');
      if (iExp.value && iExp.value < today) return bad('만료일이 오늘보다 앞입니다.');
      let role, scope, label;
      if (iRole.value.startsWith('리더')) {
        const n = (iHr.value || iName.value).trim(), L = A.leaders[n];
        if (!L) return bad(`${n || '(이름 없음)'}: 최신 인사정보에 본부장·실장·팀장으로 없어서 추가할 수 없습니다. 인사정보상 이름을 확인하세요.`);
        if (L.title === '파트장') return bad(`${n}: 파트장은 파트원 정보를 볼 권한이 없어 리더 계정을 만들 수 없습니다.`);
        role = L.title; scope = 'leader:' + n; label = `${L.org} ${L.title}`;
      } else { role = iRole.value; scope = PRESET[role]; label = role + ' 범위'; }
      adds.push({ id, name, role, scope, expires: iExp.value, label });
      iId.value = ''; iName.value = ''; iHr.value = ''; hint.className = 'sync-msg'; hint.textContent = '';
      drawAdds();
    });
    // 화면에서 못 푸는 범위(직접 지정한 실 범위 등)만 예전처럼 요청으로 보낸다
    const sendReq = async changes => {
      const at = nowText();
      const c = await seal(reqKey, { kind: 'accounts', at, by: S.ring.id, changes });
      await db.collection('requests').doc('accounts').set({ kind: 'accounts', at, by: S.ring.id, n: changes.length, c, status: 'waiting' });
    };
    // 바로 반영 (화면 표시분·엑셀 업로드분 공통)
    const apply = async (changes, st, btn) => {
      const say = (t, cls) => { st.className = 'sync-msg' + (cls ? ' ' + cls : ''); st.textContent = t; };
      if (!changes.length) return say('바꾼 내용이 없습니다.');
      if (!reqKey) return say('이 계정에는 계정 관리 권한이 없습니다.', 'bad');
      if (!db) return say('Claude에 로그인한 상태에서 아티팩트를 열어야 반영할 수 있습니다.', 'bad');
      btn.disabled = true; say('반영하는 중… (비밀번호 열쇠를 만드느라 한 명에 1초쯤 걸립니다)');
      const at = nowText(), done = [], later = [];
      try {
        const kr = await krLoad();
        if (!kr) throw new Error('계정 열쇠 파일이 없습니다. Claude Code에 "계정 게시해 줘"라고 한 번 요청하세요.');
        for (const ch of changes) {
          const prev = P.get(ch.id);
          const live = prev && !prev.st.rev;
          const base = live ? prev.st : (A.list.find(a => a.id === ch.id) || {});
          let stt = { id: ch.id, name: base.name, role: base.role, scope: base.scope, expires: base.expires || '', newpw: !!(live && prev.st.newpw) };
          let doc = live ? { ...prev.d } : {};
          if (ch.op === 'del') { doc = { rev: true }; stt = { id: ch.id, rev: true }; }
          else {
            let newpw = false;
            if (ch.op === 'add') { stt = { id: ch.id, name: ch.name, role: ch.role, scope: ch.scope, expires: ch.expires || '' }; doc = {}; newpw = true; }
            if (ch.op === 'reset') newpw = true;
            if (ch.op === 'exp') { stt.expires = ch.expires || ''; doc.x = stt.expires; }
            if (ch.op === 'upd') { if (ch.scope !== stt.scope) newpw = true; stt.name = ch.name; stt.role = ch.role; stt.scope = ch.scope; }
            if (newpw) {
              const b = await mkBundle(kr, stt, genPw());
              if (!b) { later.push(ch); continue; }
              Object.assign(doc, b); delete doc.x; stt.newpw = true;
            }
          }
          const fid = prev ? prev.fid : await idFile(ch.id);
          stt.at = at; stt.by = S.ring.id;
          delete doc.m; doc.at = at; doc.m = await seal(reqKey, stt);
          await db.collection('acct').doc(fid).set(doc);
          P.set(ch.id, { fid, d: doc, st: stt }); done.push(ch);
        }
        if (later.length) await sendReq(later);
        const cnt = k => done.filter(x => x.op === k).length;
        const msg = `바로 반영했습니다 (${at}): 추가 ${cnt('add')} · 변경 ${cnt('upd')} · 만료일 ${cnt('exp')} · 재발급 ${cnt('reset')} · 회수 ${cnt('del')}.`
          + (cnt('add') + cnt('reset') ? ' 새 비밀번호는 아래 "비밀번호 공유"에서 발송 파일로 받아 보내세요.' : '')
          + (later.length ? ` 화면에서 풀 수 없는 범위 ${later.length}건은 요청으로 보냈습니다 → Claude Code에 "계정 반영해 줘".` : '')
          + ' Claude에 로그인하지 않는 사람까지 적용하려면 Claude Code에 "계정 게시해 줘".';
        await mountAccounts(sync, msg);
      } catch (e) {
        say('반영하지 못했습니다: ' + (e.message || e) + (done.length ? ` (그 전 ${done.length}건은 반영됨)` : '') + ' 이 아티팩트의 편집 권한이 있는 HRBP 계정으로 Claude에 로그인했는지 확인하세요.', 'bad');
        btn.disabled = false;
      }
    };
    const go = el('button', { type: 'button', class: 'sync-go' }, '바로 반영');
    const st = el('div', { class: 'sync-msg' + (note ? ' ok' : '') }, note || '');
    sec.append(el('div', { class: 'sync-help' }, '새 비밀번호는 브라우저 안에서 만들어 바로 잠급니다. 화면과 저장 공간에는 평문 비밀번호가 남지 않습니다.'), go, st);
    go.addEventListener('click', () => {
      const changes = adds.map(({ label, ...x }) => ({ op: 'add', ...x }));
      for (const r of rows) {
        if (r.a.pend === 'rev') continue;
        if (r.rv.checked) { changes.push({ op: 'del', id: r.a.id }); continue; }
        if (r.exp.value !== r.a.expires) changes.push({ op: 'exp', id: r.a.id, expires: r.exp.value });
        if (r.rs.checked) changes.push({ op: 'reset', id: r.a.id });
      }
      apply(changes, st, go);
    });
    mountAccountsXlsx(sec, { ...A, list: list.filter(a => a.pend !== 'rev') }, today, nextYear, scopeText, apply);
    mountMail(sec, tw, rows, P, db, reqKey);
  }

  // ---------- 계정 관리: 비밀번호 공유 (각 계정의 비밀번호를 그 계정 아이디(회사 이메일)로만 보낸다)
  // 화면은 '발송 파일'(대상 목록 + 새 비밀번호를 메일 공개키로 잠근 것, 전체를 다시 요청 키로 잠금)만 내려받는다.
  // HRBP PC에서 비밀번호발송.bat을 더블클릭하면 회사 메일(네이버웍스 SMTP)로 한 명씩 보내고 발송 파일을 지운다.
  async function mountMail(sec, tw, rows, P, db, reqKey) {
    if (!S.data.mail) return;
    let M;
    try { M = JSON.parse(await open(S.data.mail.key, await getBin(S.data.mail.f))); } catch (e) { return; }
    const dom = '@' + (M.domain || '').toLowerCase();
    const pend = new Map(M.can.map(x => [x.id, x]));       // 메일로 보낼 수 있는 계정
    for (const [id, x] of P) {
      if (x.st.rev) { pend.delete(id); continue; }
      if (x.d.p && id.endsWith(dom)) pend.set(id, { id, name: x.st.name, issued: x.st.at, p: x.d.p });
    }
    const sent = { ...(M.sent || {}) };                      // 보낸 기록 (게시 기준)
    const filed = {};                                        // 발송 파일을 받은 기록 (저장 공간 state/mailfile)
    const fdoc = db ? db.collection('state').doc('mailfile') : null;
    if (fdoc && reqKey) try {
      const sn = await Promise.race([fdoc.get(), sleep(8000).then(() => null)]);
      if (sn && sn.exists) Object.assign(filed, JSON.parse(await open(reqKey, unb64(sn.data().c))).ids || {});
    } catch (e) { /* 기록 없음 */ }
    const st = el('div', { class: 'sync-msg' });
    const last = id => [sent[id], filed[id]].filter(Boolean).map(String).sort().pop() || '';
    const isSent = id => { const l = last(id); return !!l && l >= String((pend.get(id) || {}).issued || ''); };
    const draw = r => {
      const id = r.a.id;
      r.mc.textContent = '';
      if (!pend.has(id)) { r.mc.append(el('span', { class: 'acct-na', title: id.endsWith(dom) ? '비밀번호 원본이 없습니다. 재발급하면 보낼 수 있습니다.' : `${dom} 아이디만 메일로 보낼 수 있습니다.` }, '—')); return; }
      if (isSent(id)) {
        r.mc.append(el('span', { class: 'acct-sent' }, (sent[id] && String(sent[id]) === last(id) ? '보냄 ' : '파일 받음 ') + last(id).slice(5, 10) + ' '));
        const b = el('button', { type: 'button', class: 'acct-mbtn acct-re' }, '다시 받기'); b.addEventListener('click', () => ask([r], true)); r.mc.append(b);
        return;
      }
      const b = el('button', { type: 'button', class: 'acct-mbtn' }, '발송 파일'); b.addEventListener('click', () => ask([r])); r.mc.append(b);
    };
    const todo = () => rows.filter(r => pend.has(r.a.id) && !isSent(r.a.id) && !r.rv.checked && r.a.pend !== 'rev');
    rows.forEach(draw);
    const box = el('div', { class: 'acct-mailbox' });
    const all = el('button', { type: 'button', class: 'sync-go' });
    const conf = el('div', { class: 'acct-conf', hidden: '' });
    const redrawAll = () => { const n = todo().length; all.textContent = `아직 안 보낸 ${n}명 발송 파일 받기`; all.disabled = !n; };
    redrawAll();
    box.append(el('div', { class: 'sync-h' }, '비밀번호 공유 (메일)'),
      el('p', { class: 'sync-help' }, `"발송 파일 받기"를 누른 뒤 HRBP PC의 비밀번호발송.bat을 더블클릭하면 바로 보냅니다(다운로드 폴더의 발송 파일을 모두 처리하고, 같은 사람은 한 번만 보냄). 각 계정의 비밀번호는 그 계정 아이디(${dom} 메일)로만 가고, 메일 한 통에는 한 사람의 정보만 들어갑니다. 발송 파일은 암호화되어 있고 이 PC에서만 풀리며, 보낸 뒤 자동으로 지워집니다.`),
      all, conf, st);
    tw.after(box);
    all.addEventListener('click', () => ask(todo()));
    function ask(list, again) {
      if (!list.length) return;
      conf.hidden = false; conf.textContent = '';
      const names = list.slice(0, 5).map(r => `${pend.get(r.a.id).name}(${r.a.id})`).join(', ') + (list.length > 5 ? ` 외 ${list.length - 5}명` : '');
      const ok = el('button', { type: 'button', class: 'sync-go' }, `${list.length}명 발송 파일 받기`);
      const no = el('button', { type: 'button', class: 'acct-rm' }, '취소');
      conf.append(el('div', {}, again ? `${names}에게 같은 비밀번호 메일을 한 번 더 보낼 파일을 받습니다. (비밀번호를 바꾸려면 '비밀번호 재발급'을 쓰세요)` : `${names}에게 각자 본인 비밀번호 메일을 보낼 파일을 받습니다.`), ok, no);
      no.addEventListener('click', () => { conf.hidden = true; });
      ok.addEventListener('click', () => { conf.hidden = true; run(list); });
    }
    const say = (t, cls) => { st.className = 'sync-msg' + (cls ? ' ' + cls : ''); st.textContent = t; };
    async function run(list) {
      if (!reqKey) return say('이 계정에는 발송 권한이 없습니다.', 'bad');
      all.disabled = true;
      const at = nowText();
      try {
        const items = list.map(r => { const x = pend.get(r.a.id); return { id: r.a.id, name: x.name || r.a.name, exp: r.a.expires || '', ...(x.p ? { p: x.p } : {}) }; });
        const c = await seal(reqKey, { kind: 'pwmail', at, by: S.ring.id, items });
        await saveFile(`직무레벨위키_비밀번호발송_${at.replace(/[-: ]/g, '').slice(2)}.txt`, enc.encode(c));
        list.forEach(r => { filed[r.a.id] = at; });
        if (fdoc) try { await fdoc.set({ at, c: await seal(reqKey, { ids: filed }) }); } catch (e) { /* 기록 실패: 화면 표시만 늦음 */ }
        rows.forEach(draw);
        say(`발송 파일을 받았습니다 (${list.length}명). HRBP PC에서 비밀번호발송.bat을 더블클릭하세요.`, 'ok');
      } catch (e) {
        say(e && e.code === 'declined' ? '받기를 취소했습니다.' : '발송 파일을 받지 못했습니다. (' + ((e && (e.code || e.message)) || e) + ')', 'bad');
      } finally { redrawAll(); }
    }
  }

  // ---------- 계정 관리: 엑셀로 한꺼번에 (다운로드 → 고쳐서 업로드 → 바로 반영)
  const XH = ['아이디 (회사 이메일)', '이름', '역할', '인사정보 이름 (리더만)', '만료일 (YYYY-MM-DD)', '비밀번호 재발급 (O)', '회수 (O)', '열람 범위 (참고, 고치지 않음)'];
  const XROLES = ['리더', 'HRBP', '채용팀', '구성원', '기타'];
  let DL = undefined;
  async function downloadsNs() {
    if (DL !== undefined) return DL;
    try { DL = window.claude && typeof window.claude.use === 'function' ? await window.claude.use('downloads') : null; } catch (e) { DL = null; }
    return DL;
  }
  async function saveFile(filename, bytes) {
    const dl = await downloadsNs();
    if (dl) return dl.save({ filename, data: bytes });
    const a = el('a', { href: URL.createObjectURL(new Blob([bytes])), download: filename });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    return { status: 'saved' };
  }
  function mountAccountsXlsx(sec, A, today, nextYear, scopeText, send) {
    const box = el('div', { class: 'acct-xl' });
    sec.append(el('div', { class: 'sync-h' }, '엑셀로 한꺼번에'), box);
    box.append(el('div', { class: 'sync-help' }, '① 엑셀 받기: 현재 계정과 함께, 아직 계정이 없는 리더(위키에 팀 페이지가 있는 본부장·실장·팀장·파트장)가 아이디 빈칸으로 들어 있습니다. ② 엑셀에서 아이디(회사 이메일)를 채우거나, 역할·만료일을 고치고, 재발급·회수 칸에 O를 넣습니다. 아이디가 빈 줄은 무시합니다. ③ 고친 파일을 올리면 바뀌는 내용을 먼저 보여 줍니다. ④ 확인 후 바로 반영하세요. 파일에 없는 계정은 그대로 둡니다.'));
    const dBtn = el('button', { type: 'button', class: 'sync-go' }, '계정 목록 엑셀 받기');
    const file = el('input', { type: 'file', accept: '.xlsx,.csv' });
    const pick = el('label', { class: 'sync-pick' }, '고친 엑셀 올리기 '); pick.append(file);
    const msg = el('div', { class: 'sync-msg' }), out = el('div', { class: 'sync-out' });
    box.append(dBtn, pick, msg, out);
    const roleOf = a => {
      if (a.scope.startsWith('leader:')) return ['리더', a.scope.slice(7)];
      const hit = Object.entries(PRESET).find(([, v]) => v === a.scope.trim());
      return [hit ? hit[0] : '기타', ''];
    };
    dBtn.addEventListener('click', async () => {
      const rows = [XH];
      for (const a of A.list) { const [r, n] = roleOf(a); rows.push([a.id, a.name, r, n, a.expires, '', '', r === '기타' ? `직접 지정 범위: ${a.scope}` : scopeText(a)]); }
      const have = new Set(A.list.filter(a => a.scope.startsWith('leader:')).map(a => a.scope.slice(7)));
      Object.entries(A.leaders).filter(([n, L]) => !have.has(n) && L.n > 0 && L.title !== '파트장').sort((x, y) => (x[1].org + x[0]).localeCompare(y[1].org + y[0], 'ko'))
        .forEach(([n, L]) => rows.push(['', n.replace(/[A-Z]$/, ''), '리더', n, nextYear, '', '', `${L.org} ${L.title} (팀 ${L.n}개) · 계정 없음`]));
      const last = rows.length + 300;
      const help = [['계정 목록 작성 방법'], [''],
        ['• 아이디: 회사 이메일. 아이디가 빈 줄은 무시합니다. 계정이 없는 리더는 아이디만 채우면 만들어집니다.'],
        ['• 역할: 리더 / HRBP / 채용팀 / 구성원 중에서 고릅니다. 열람 범위는 역할에 따라 자동으로 정해집니다.'],
        ['   - 리더: 인사정보 이름의 직책으로 범위가 정해집니다(팀장·파트장 = 본인 팀, 실장 = 같은 실, 본부장 = 같은 본부).'],
        ['   - HRBP: 전체 + 매칭 현황 + HRBP 전용 + 기준일 보기 / 채용팀: 전체 + 매칭 현황 + 기준일 보기 / 구성원: 구성원용 페이지만'],
        ['   - 기타: 화면 밖에서 범위를 직접 지정한 계정입니다. 범위는 그대로 두고 이름·만료일·재발급·회수만 바뀝니다.'],
        ['• 인사정보 이름: 리더만 씁니다. 최신 인사정보의 이름(동명이인은 A·B 포함)이어야 하고, 본부장·실장·팀장·파트장이어야 합니다.'],
        ['• 만료일: 2027-12-31 형식. 비워 두면 만료 없음.'],
        ['• 비밀번호 재발급·회수: 해당 칸에 O. 지금 로그인한 계정은 회수할 수 없습니다.'],
        ['• 열람 범위(회색) 칸은 참고용이라 고쳐도 반영되지 않습니다.'],
        ['• 파일에서 줄을 지워도 계정은 회수되지 않습니다. 회수하려면 회수 칸에 O를 넣으세요.'],
        ['• 이 파일에는 회사 이메일과 이름이 있으니 메일·메신저로 보내지 말고 작업 후 지우세요.']];
      const bytes = WikiXlsx.write([
        { name: '계정', rows, header: true, widths: [30, 12, 9, 18, 18, 17, 9, 48], grey: [7],
          validations: [{ sqref: `C2:C${last}`, list: XROLES }, { sqref: `F2:G${last}`, list: ['O'] }] },
        { name: '작성 방법', rows: help, widths: [110] }]);
      const ymd = today.replace(/-/g, '').slice(2);
      try { await saveFile(`직무레벨위키_계정목록_${ymd}.xlsx`, bytes); msg.className = 'sync-msg'; msg.textContent = `받았습니다: 현재 계정 ${A.list.length}개 + 계정 없는 리더 ${rows.length - 1 - A.list.length}명.`; }
      catch (e) { msg.className = 'sync-msg bad'; msg.textContent = e && e.code === 'declined' ? '받기를 취소했습니다.' : '파일을 받지 못했습니다. (' + ((e && (e.code || e.message)) || e) + ')'; }
    });
    file.addEventListener('change', async () => {
      out.textContent = ''; msg.textContent = '';
      const f = file.files[0]; if (!f) return;
      let grid;
      try {
        const buf = await f.arrayBuffer();
        if (/\.csv$/i.test(f.name)) {
          let text; try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch (e) { text = new TextDecoder('euc-kr').decode(buf); }
          grid = WikiRoster.parseCSV(text.replace(/^\uFEFF/, ''));
        } else grid = await WikiXlsx.read(buf, '계정', [4]);
      } catch (e) { msg.className = 'sync-msg bad'; msg.textContent = '파일을 읽지 못했습니다: ' + (e.message || e); file.value = ''; return; }
      const res = planFromGrid(grid, A, today);
      file.value = '';
      drawPlan(out, res, send);
    });
  }
  // 엑셀 표 → 변경 목록 (오류가 있으면 보내지 않음)
  function planFromGrid(grid, A, today) {
    const head = (grid[0] || []).map(x => String(x || ''));
    const at = (k, d) => { const i = head.findIndex(h => h.replace(/\s/g, '').startsWith(k)); return i >= 0 ? i : d; };
    const C = { id: at('아이디', 0), name: at('이름', 1), role: at('역할', 2), hr: at('인사정보', 3), exp: at('만료일', 4), reset: at('비밀번호', 5), del: at('회수', 6) };
    const yes = v => /^(o|ㅇ|v|y|yes|1|true|○|●|√)$/i.test(String(v || '').trim());
    const normDate = v => {
      v = String(v || '').trim(); if (!v) return '';
      const m = v.match(/^(\d{4})[-./ ]\s*(\d{1,2})[-./ ]\s*(\d{1,2})\.?$/);
      if (!m) return null;
      const d = `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')}`;
      return isNaN(Date.parse(d)) ? null : d;
    };
    const byId = new Map(A.list.map(a => [a.id, a]));
    const seen = new Set(), changes = [], errors = [], view = [];
    let blank = 0;
    for (let i = 1; i < grid.length; i++) {
      const r = grid[i] || []; const g = k => String(r[C[k]] ?? '').trim();
      const line = `${i + 1}행`;
      const id = g('id').toLowerCase();
      if (!id) { if (r.some(x => String(x || '').trim())) blank++; continue; }
      const cur = byId.get(id);
      if (!cur && !EMAIL.test(id)) { errors.push(`${line} ${id}: 아이디는 회사 이메일 형식이어야 합니다.`); continue; }
      if (seen.has(id)) { errors.push(`${line} ${id}: 같은 아이디가 파일에 두 번 있습니다.`); continue; }
      seen.add(id);
      const name = g('name').replace(/[\r\n,"]/g, ' ').slice(0, 40);
      const roleIn = g('role').replace(/\s/g, ''), hr = g('hr') || g('name');
      const exp = normDate(g('exp'));
      if (exp === null) { errors.push(`${line} ${id}: 만료일 '${g('exp')}'을 날짜로 읽지 못했습니다 (예: 2027-12-31).`); continue; }
      const del = yes(g('del')), reset = yes(g('reset'));
      // 역할 → 범위
      let role, scope, label;
      if (roleIn.startsWith('리더')) {
        const L = A.leaders[hr];
        if (!L) { errors.push(`${line} ${id}: '${hr}'은 최신 인사정보에 본부장·실장·팀장으로 없습니다. 인사정보 이름을 확인하세요.`); continue; }
        if (L.title === '파트장') { errors.push(`${line} ${id}: '${hr}'은 파트장입니다. 파트장은 파트원 정보를 볼 권한이 없어 리더 계정을 만들 수 없습니다.`); continue; }
        role = L.title; scope = 'leader:' + hr; label = `${L.org} ${L.title}`;
      } else if (PRESET[roleIn]) { role = roleIn; scope = PRESET[roleIn]; label = roleIn + ' 범위'; }
      else if (roleIn === '기타' || (!roleIn && cur)) {
        if (!cur) { errors.push(`${line} ${id}: 새 계정은 역할을 리더·HRBP·채용팀·구성원 중에서 골라야 합니다.`); continue; }
        role = cur.role; scope = cur.scope; label = '기존 범위 유지';
      } else { errors.push(`${line} ${id}: 역할 '${g('role')}'을 알 수 없습니다 (리더·HRBP·채용팀·구성원·기타).`); continue; }
      if (!cur) {
        if (del) continue;
        if (!name) { errors.push(`${line} ${id}: 이름이 비어 있습니다.`); continue; }
        if (exp && exp < today) { errors.push(`${line} ${id}: 만료일이 오늘보다 앞입니다.`); continue; }
        changes.push({ op: 'add', id, name, role, scope, expires: exp }); view.push(['추가', id, `${name} · ${label} · 만료 ${exp || '없음'}`]);
        continue;
      }
      if (del) {
        if (id === S.ring.id) { errors.push(`${line} ${id}: 지금 로그인한 계정은 회수할 수 없습니다.`); continue; }
        changes.push({ op: 'del', id }); view.push(['회수', id, cur.name]); continue;
      }
      const nm = name || cur.name;
      if (scope !== cur.scope || nm !== cur.name || role !== cur.role) {
        changes.push({ op: 'upd', id, name: nm, role, scope });
        view.push(['변경', id, `${cur.name}/${cur.role} → ${nm}/${role}${scope !== cur.scope ? ' · ' + label : ''}`]);
      }
      if (exp !== (cur.expires || '')) { changes.push({ op: 'exp', id, expires: exp }); view.push(['만료일', id, `${cur.expires || '없음'} → ${exp || '없음'}`]); }
      if (reset) { changes.push({ op: 'reset', id }); view.push(['재발급', id, cur.name]); }
    }
    const untouched = A.list.filter(a => !seen.has(a.id)).length;
    return { changes, errors, view, blank, untouched };
  }
  function drawPlan(out, res, send) {
    out.textContent = '';
    const cnt = k => res.changes.filter(x => x.op === k).length;
    out.append(el('div', { class: 'sync-h' }, `바뀌는 내용: 추가 ${cnt('add')} · 변경 ${cnt('upd')} · 만료일 ${cnt('exp')} · 재발급 ${cnt('reset')} · 회수 ${cnt('del')}`
      + (res.blank ? ` (아이디 빈 줄 ${res.blank}개 무시)` : '') + (res.untouched ? ` · 파일에 없는 계정 ${res.untouched}개는 그대로` : '')));
    if (res.errors.length) {
      const ul = el('ul', { class: 'acct-err' });
      res.errors.forEach(t => ul.append(el('li', {}, t)));
      out.append(el('div', { class: 'sync-msg bad' }, `고칠 곳 ${res.errors.length}개: 엑셀을 고쳐 다시 올리세요. 오류가 있으면 보내지 않습니다.`), ul);
    }
    if (res.view.length) {
      const tb = el('table', { class: 'acct-t' }), tr = el('tr'), tbody = el('tbody');
      ['작업', '아이디', '내용'].forEach(t => tr.append(el('th', {}, t)));
      const th = el('thead'); th.append(tr); tb.append(th, tbody);
      res.view.forEach(v => { const r = el('tr'); v.forEach(x => r.append(el('td', {}, x))); tbody.append(r); });
      const tw = el('div', { class: 'tw' }); tw.append(tb); out.append(tw);
    }
    if (!res.errors.length && res.changes.length) {
      const b = el('button', { type: 'button', class: 'sync-go' }, `엑셀 내용 바로 반영 (${res.changes.length}건)`);
      const st = el('div', { class: 'sync-msg' });
      out.append(el('div', { class: 'sync-help' }, '위 화면의 표에서 따로 표시한 내용은 함께 반영하지 않습니다. 여러 명이면 한 명에 1초쯤 걸립니다.'), b, st);
      b.addEventListener('click', () => send(res.changes, st, b));
    } else if (!res.errors.length) out.append(el('div', { class: 'sync-msg' }, '바뀌는 내용이 없습니다.'));
  }

  // ---------- HRBP 페이지: 인사정보 CSV → 팀 구성원표 일괄 반영
  async function mountSync(box) {
    box.className = 'sync';
    const say = (t, cls) => { const d = el('div', { class: 'sync-msg' + (cls ? ' ' + cls : '') }, t); box.append(d); return d; };
    if (!S.data.roster) { say('이 계정에는 반영 권한이 없습니다.'); return; }
    if (!SITE.repo && !SITE.artifact) { say('반영할 저장소가 설정되어 있지 않습니다. 정기 빌드 때 encrypt_site.mjs에 --repo를 지정하세요.'); return; }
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
        const rows = WikiRoster.parseCSV(text);
        const { hr, unknown } = WikiRoster.hrFromRows(M, rows);
        text = null;
        const d = WikiRoster.diff(M, state ? state.hr : WikiRoster.baseline(M), hr);
        pending = { hr, rows, name: f.name };
        showDiff(d, unknown, f.name);
      } catch (e) { out.append(el('div', { class: 'sync-msg bad' }, '파일을 읽지 못했습니다: ' + e.message)); }
    });

    // 아티팩트판: 읽은 6개 열을 반영 요청 키로 암호화(gzip 후 AES-GCM)해 Claude 저장 공간에 보낸다.
    // 저장 공간 규칙: 편집자(HRBP)만 읽기·쓰기. 평문은 어디에도 저장되지 않고, Claude Code가 _private 키로 풀어 빌드한다.
    function mountRequest(out) {
      const now = new Date(), next1 = new Date(now.getFullYear(), now.getMonth() + (now.getDate() === 1 ? 0 : 1), 1);
      const pad = n => String(n).padStart(2, '0');
      const m1 = `${next1.getFullYear()}-${pad(next1.getMonth() + 1)}-01`;
      const box = el('div', { class: 'req' });
      const chk = el('input', { type: 'checkbox' });
      const mon = el('input', { type: 'month', value: m1.slice(0, 7) });
      const lab = el('label', { class: 'req-m' }); lab.append(chk, ' 월별 기준일로도 저장: ', mon, ' 1일자');
      const go = el('button', { type: 'button', class: 'sync-go' }, '반영 요청 보내기');
      const st = el('div', { class: 'sync-msg' });
      box.append(el('div', { class: 'sync-help' }, '확인했으면 반영 요청을 보내세요. 그다음 Claude Code에 "인사정보 반영해 줘"라고 하면 다시 빌드해 같은 링크로 게시합니다. 보내는 내용은 6개 열뿐이며 암호화되어 저장됩니다.'), lab, go, st);
      out.append(box);
      go.addEventListener('click', async () => {
        if (!pending) return;
        if (!S.data.req) { st.className = 'sync-msg bad'; st.textContent = '이 계정에는 반영 요청 권한이 없습니다.'; return; }
        if (!DB) { st.className = 'sync-msg bad'; st.textContent = 'Claude에 로그인한 상태에서 아티팩트를 열어야 보낼 수 있습니다.'; return; }
        go.disabled = true; st.className = 'sync-msg'; st.textContent = '암호화하는 중…';
        try {
          const at = new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16).replace('T', ' ');
          const body = enc.encode(JSON.stringify({ file: pending.name, at, by: S.ring.id, rows: pending.rows }));
          const gz = new Uint8Array(await new Response(new Blob([body]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer());
          const ct = await seal(await aes(unb64(S.data.req)), { gz: b64(gz) });
          const CH = 200000, parts = [];
          for (let i = 0; i < ct.length; i += CH) parts.push(ct.slice(i, i + CH));
          st.textContent = `보내는 중… (${parts.length}조각)`;
          for (let i = 0; i < parts.length; i++) await DB.collection('reqparts').doc('p' + i).set({ c: parts[i] });
          await DB.collection('requests').doc('current').set({
            n: parts.length, at, file: pending.name, by: S.ring.id, rows: pending.rows.length,
            month: chk.checked && mon.value ? mon.value + '-01' : '', status: 'waiting' });
          st.className = 'sync-msg ok';
          st.textContent = `보냈습니다 (${at}, ${pending.rows.length}명). Claude Code에 "인사정보 반영해 줘"라고 요청하세요.`;
        } catch (e) {
          st.className = 'sync-msg bad';
          st.textContent = '보내지 못했습니다. 이 아티팩트의 편집 권한이 있는 HRBP 계정으로 Claude에 로그인했는지 확인하세요. (' + (e.message || e) + ')';
        } finally { go.disabled = false; }
      });
    }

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
      if (SITE.artifact) { mountRequest(out); return; }  // 아티팩트: 반영 요청 보내기 → Claude Code가 재빌드·재게시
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
          for (const t of M.teams) if (S.data.rk && S.data.rk[t.t])  // 채용팀용: 기대 레벨 열을 뺀 표를 채용팀 열쇠로
            files.push({ path: await rPath('r:' + t.t), content: await seal(await aes(unb64(S.data.rk[t.t])), { at, html: stripExpected(html[t.t]) }) });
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

  // 첫 화면 고르기: 구성원용(로그인 없음) / 리더 및 관리자용(아이디·비밀번호). 구성원 공용 계정이 없는 빌드(GitHub판)는 바로 로그인 칸
  function showPick(on) {
    const g = !!(SITE && SITE.guest);
    on = on && g;
    $('pick').hidden = !on; $('lgn').hidden = on; $('pb').hidden = on || !g;
    if (on) $('msg').textContent = '';
  }
  async function guestIn() {
    $('pm').disabled = true; $('msg').textContent = '여는 중…';
    try { await login(SITE.guest.id, null, SITE.guest.k); S.guest = true; await enter(); }
    catch (e) { $('msg').textContent = e.message === 'exp' ? '구성원용 화면의 사용 기간이 끝났습니다. 담당 HRBP에 문의하세요.' : '구성원용 화면을 열지 못했습니다. 잠시 뒤 새로고침하세요.'; }
    finally { $('pm').disabled = false; }
  }
  function lock() {
    S = null; $('view').textContent = ''; $('nav').textContent = ''; $('wm').textContent = '';
    $('app').hidden = true; $('login').hidden = false; $('upw').value = ''; showPick(true);
    if (SITE.artifact) { if (location.hash) location.hash = ''; }
    else history.replaceState(null, '', location.pathname);
    showSaved();
  }

  // ---------- 아티팩트판 자동 로그인 (HR 팀 플랜 구성원 전용)
  // Claude가 주는 '본인만 읽는 저장 칸'(data/users/<id>/, 소유자도 못 읽음)에 비밀번호에서 만든 키를 둔다.
  // 조직 밖 사람(링크 공개로 들어온 리더·구성원)에게는 이 칸이 없으므로 체크박스가 나오지 않는다.
  async function savedDoc() { return REMEMBER ? REMEMBER.db.collection('data/users/' + REMEMBER.uid).doc('wiki-login') : null; }
  async function readSaved() {
    const d = await savedDoc(); if (!d) return null;
    try { const snap = await d.get(); return snap.exists ? snap.data() : null; } catch (e) { return null; }
  }
  async function forget() { const d = await savedDoc(); if (d) try { await d.delete(); } catch (e) { /* 무시 */ } }
  async function showSaved() {
    const b = $('auto'); if (!b) return;
    const v = await readSaved();
    b.hidden = !v || !!S;
    if (v) b.textContent = `저장된 로그인으로 열기 (${v.id})`;
  }
  async function setupRemember() {
    const cl = window.claude;
    if (!SITE.artifact || !cl || typeof cl.use !== 'function') { dbSet(null); return; }
    let user = null, db = null;
    try { [user, db] = await Promise.all([cl.use('user'), cl.use('db')]); } catch (e) { dbSet(null); return; }
    dbSet(db || null);
    if (user) try { const me = await user.me(); if (me && me.email && !$('uid').value) $('uid').value = me.email; } catch (e) { /* 이메일 미제공 */ }
    DB = db;
    if (!user || !db) return;
    let uid; try { uid = await user.id(); } catch (e) { return; }
    if (!uid) return;
    REMEMBER = { db, uid };
    $('rem').hidden = false;
    const v = await readSaved();
    if (v && !S) {  // 저장된 키로 바로 연다. 계정 회수·비밀번호 재발급으로 안 맞으면 지우고 로그인 화면
      $('msg').textContent = '저장된 로그인으로 여는 중…';
      try { await login(v.id, null, v.k); await enter(); }
      catch (e) { if (e.message === 'load') { $('msg').textContent = '사이트 파일을 불러오지 못했습니다. 잠시 뒤 새로고침하세요.'; return; } await forget(); $('msg').textContent = e.message === 'exp' ? '사용 기간이 끝난 계정입니다. 담당 HRBP에 문의하세요.' : '저장된 로그인이 더 이상 맞지 않습니다. 다시 로그인하세요.'; }
    }
    showSaved();
  }
  async function enter() {
    $('msg').textContent = ''; $('upw').value = '';
    $('login').hidden = true; $('app').hidden = false;
    buildNav(); poke(); await route();
  }
  function poke() { clearTimeout(idleT); idleT = setTimeout(() => { if (S) { lock(); $('msg').textContent = '30분 동안 사용하지 않아 로그아웃했습니다.'; } }, IDLE_MS); }

  // 복사해 붙인 비밀번호 정리: 공백·줄바꿈·Word 특수 공백 제거, Word가 바꾼 긴 대시(–—)는 하이픈으로 (발급 비밀번호는 영문·숫자·하이픈만)
  const cleanPw = pw => String(pw || '').replace(/[\s\u00a0\u200b-\u200d\u2060\ufeff]/g, '').replace(/[\u2010-\u2015\u2212\uff0d]/g, '-');
  async function doLogin(id, pw) {
    pw = cleanPw(pw);
    $('go').disabled = true; $('msg').textContent = '확인 중…';
    try {
      await login(id, pw);
      if (REMEMBER && $('remc').checked && LAST) {
        try { await (await savedDoc()).set({ id: LAST.id, k: LAST.k, at: new Date().toISOString().slice(0, 10) }); } catch (e) { /* 저장 실패: 다음에 다시 로그인 */ }
      }
      await enter();
    } catch (e) {
      $('msg').textContent = e.message === 'exp' ? '사용 기간이 끝난 계정입니다. 담당 HRBP에 문의하세요.'
        : e.message === 'bad' ? '아이디 또는 비밀번호가 맞지 않습니다.'
        : '사이트 파일을 불러오지 못했습니다. 잠시 뒤 새로고침하고 다시 로그인하세요. (' + (e.message === 'load' ? (e.cause && e.cause.message) || '네트워크' : e.message) + ')';
      if (e.message !== 'bad' && e.message !== 'exp') console.error('login', e, e.url || '');
    } finally { $('go').disabled = false; }
  }

  async function init() {
    SITE = await getJSON('site.json');
    // 배포 직후 브라우저에 남은 이전 화면 코드가 새 데이터와 섞이지 않게: 버전이 다르면 한 번 새로 불러온다
    if (SITE.v && SITE.v !== 'mxpwegui' && !sessionStorage.getItem('rl' + SITE.v)) {
      sessionStorage.setItem('rl' + SITE.v, '1'); location.replace(location.pathname + '?v=' + SITE.v + location.hash); return;
    }
    $('lf').addEventListener('submit', e => { e.preventDefault(); doLogin($('uid').value, $('upw').value); });
    $('pm').addEventListener('click', guestIn);
    $('pl').addEventListener('click', () => { showPick(false); $('uid').focus(); });
    $('pb').addEventListener('click', () => showPick(true));
    showPick(true);
    if ($('auto')) $('auto').addEventListener('click', async () => {
      const v = await readSaved(); if (!v) return showSaved();
      try { await login(v.id, null, v.k); await enter(); } catch (e) { if (e.message === 'load') { $('msg').textContent = '사이트 파일을 불러오지 못했습니다. 잠시 뒤 새로고침하세요.'; showSaved(); return; } await forget(); $('msg').textContent = '저장된 로그인이 더 이상 맞지 않습니다. 다시 로그인하세요.'; showSaved(); }
    });
    if (SITE.artifact) setupRemember(); else dbSet(null);  // 기다리지 않는다 (플랫폼 응답이 늦어도 로그인 화면은 바로 쓸 수 있게)
    window.addEventListener('hashchange', route);
    ['click', 'keydown', 'scroll', 'mousemove'].forEach(t => window.addEventListener(t, poke, { passive: true }));
    // 로컬 테스트 빌드 전용 자동 로그인 (배포본은 test=false)
    if (SITE.test && location.hash.startsWith('#t=')) {
      const [i, ...pw] = decodeURIComponent(location.hash.slice(3)).split(':');
      const target = new URLSearchParams(location.search).get('p');
      history.replaceState(null, '', location.pathname + (target ? toHash(target) : ''));
      await doLogin(i, pw.join(':'));
    }
  }
  init();
})();
