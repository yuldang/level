// 팀 페이지 '레벨별 구성원' 표 계산 — 브라우저(HRBP 페이지 인사정보 반영)와 빌드 점검(encrypt_site.mjs)이 같이 쓴다.
// 규칙은 build_wiki.py team_md()와 같아야 한다. 빌드 때 encrypt_site.mjs가 이 결과와 파이썬 표를 비교해 다르면 멈춘다.
// M = roster_master (build_wiki.py가 만든 원자료: 팀, 레벨 매칭 구성원, 연차, 조직 경로표 …)
// hr = [{name, status, biz, hq, sil, team, title, joined}]  (인사정보 CSV를 읽은 결과)
(function (g) {
  'use strict';
  const nz = s => String(s || '').replace(/\s+/g, '').toLowerCase();
  const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const ACTIVE = s => s === '재직' || s === '휴직';
  const NEED = ['성명', '재직상태', '부문(사업부)', '소속조직', '직책', '입사일'];

  function parseCSV(text) {  // 따옴표 지원 CSV → 필요한 6개 열만 남긴 객체 배열
    const rows = []; let row = [], cur = '', q = false;
    text = text.replace(/^﻿/, '');
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) { if (c === '"' && text[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
      else if (c === '"') q = true;
      else if (c === ',') { row.push(cur); cur = ''; }
      else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cur); rows.push(row); row = []; cur = ''; }
      else cur += c;
    }
    if (cur || row.length) { row.push(cur); rows.push(row); }
    const body = rows.filter(r => r.some(x => x.trim()));
    if (!body.length) throw new Error('빈 파일입니다.');
    const h = body[0].map(x => x.trim());
    const miss = NEED.filter(k => !h.includes(k));
    if (miss.length) throw new Error('인사정보 파일 형식이 아닙니다. 없는 열: ' + miss.join(', '));
    const ix = Object.fromEntries(NEED.map(k => [k, h.indexOf(k)]));
    return body.slice(1).map(r => Object.fromEntries(NEED.map(k => [k, (r[ix[k]] || '').trim()])));
  }

  // hr_csv.py load_hr_csv()와 같은 규칙으로 소속조직 → 본부·실·팀
  function hrFromRows(M, rows) {
    const alone = new Set(M.biz_alone), unknown = {};
    const hr = rows.filter(r => r['성명']).map(r => {
      const b = r['부문(사업부)'], org = r['소속조직'];
      const st = r['재직상태'] === '퇴사' ? '퇴직' : r['재직상태'];
      let hit = M.orgmap[b + '|' + nz(org)];
      if (!hit && org.includes(' ')) {
        const w = org.split(/\s+/);
        for (let i = w.length - 1; i > 0 && !hit; i--) hit = M.orgmap[b + '|' + nz(w.slice(0, i).join(' '))];
      }
      let hq = '', sil = '', team = '';
      if (hit) [hq, sil, team] = hit;
      else if (!(alone.has(nz(org)) || !org)) { team = org; if (ACTIVE(st)) unknown[b + ' ' + org] = (unknown[b + ' ' + org] || 0) + 1; }
      return { name: r['성명'], status: st, biz: b, hq, sil, team, title: r['직책'], joined: (r['입사일'] || '').slice(0, 10) };
    });
    return { hr, unknown: Object.entries(unknown).map(([k, n]) => ({ org: k, n })) };
  }

  function ctx(M) {
    const exact = {}, byTeam = {};
    for (const t of M.teams) {
      exact[[t.biz, t.hq, t.sil, t.team].join('|')] = t;
      (byTeam[t.biz + '|' + t.team] ||= []).push(t);
    }
    const ten = {};
    for (const [n, tm, mo] of (M.ten ? M.ten.rows : [])) (ten[n] ||= []).push({ tm, mo });
    return {
      exactOf: r => exact[[r.biz, r.hq, r.sil, r.team].join('|')] || null,
      pageOf: r => exact[[r.biz, r.hq, r.sil, r.team].join('|')] || ((byTeam[r.biz + '|' + r.team] || []).length === 1 ? byTeam[r.biz + '|' + r.team][0] : null),
      years(name, team) {
        let c = ten[name] || [];
        if (c.length > 1) { const f = c.filter(x => x.tm === team); c = f.length ? f : c; }
        return c.length === 1 ? c[0].mo / 12 : null;
      },
    };
  }

  // 레벨 매칭 구성원의 현재 상태: 파일에 있으면 파일 기준, 없으면 빌드 때 상태 그대로
  function memberState(M, C, hr) {
    const byName = {};
    for (const r of hr) (byName[r.name] ||= []).push(r);
    return M.members.map(m => {
      let c = byName[m.n] || [];
      const act = c.filter(r => ACTIVE(r.status));
      if (act.length) c = act.length > 1 ? (act.filter(r => r.team === m.t).length ? act.filter(r => r.team === m.t) : act) : act;
      const r = c[0];
      const base = m.d.replace(/\(퇴사\)$/, '');
      if (!r) return { ...m, cur: { st: m.st, ti: m.ti, team: m.t, p: m.p, d: m.d, inFile: false } };
      const st = r.status;
      const pg = st === '퇴직' ? m.p : (C.pageOf(r) || {}).t || null;
      return { ...m, cur: { st, ti: r.title, team: st === '퇴직' ? m.t : r.team, p: pg, d: st === '퇴직' ? base + '(퇴사)' : (m.st === '퇴직' ? base : m.d), inFile: true, r } };
    });
  }

  function render(M, hr) {
    const C = ctx(M);
    const LEAD = new Set(M.lead_t), base = M.ten ? M.ten.base : null;
    const expected = y => { let e = null; for (const b of M.bands) if (y >= b.from) e = b.level; return e; };
    const expInfo = (st, name, team) => {
      if (st === '퇴직') return ['-', '퇴사'];
      const y = M.ten ? C.years(name, team) : null;
      if (y == null) return ['-', '연차 정보 없음'];
      return [expected(y), '-'];
    };
    const expCell = (e, mk) => `<span class="exp">${e !== '-' ? e : (mk.startsWith('연차 정보 없음') ? esc(mk) : '-')}</span>`;
    const who = (d, ti, st) => esc(d + (LEAD.has(ti) ? ` (${ti})` : '') + (st === '휴직' ? ' (휴직)' : ''));
    const jobA = j => `<a href="#/job/${M.slug[j]}">${esc(j)}</a>`;
    const ms = memberState(M, C, hr);
    const matched = new Set(M.members.map(m => m.n));
    const roster = hr.filter(r => ACTIVE(r.status) && r.team);
    const out = {};
    for (const t of M.teams) {
      const here = ms.filter(m => m.cur.p === t.t);
      const jobs = [...new Set([...t.jobs, ...here.map(m => m.job)])].sort((a, b) => M.job_order.indexOf(a) - M.job_order.indexOf(b));
      const rows = [];
      for (const job of jobs) {
        const xs = here.filter(m => m.job === job)
          .sort((a, b) => ((a.cur.st === '퇴직') - (b.cur.st === '퇴직')) || (M.lv.indexOf(a.lv) - M.lv.indexOf(b.lv)));
        for (const m of xs) {
          const [e, mk] = expInfo(m.cur.st, m.n, m.cur.team);
          rows.push([jobA(job), who(m.cur.d, m.cur.ti, m.cur.st), `<b>${m.lv}</b>`, expCell(e, mk)]);
        }
        if (!xs.length) rows.push([jobA(job), '(매칭 당시 구성원이 모두 퇴사·이동해 현재 매칭된 구성원 없음)', '-', '-']);
      }
      const mine = roster.filter(r => C.exactOf(r) === t);
      for (const r of mine.filter(r => M.nt[r.name] && !matched.has(r.name))) {
        const why = M.nt[r.name].replace(/\s*\(레벨제 대상 아님\)/, '');
        rows.push(['-', who(r.name, r.title, r.status) + `<span class="exp"> · ${esc(why)}</span>`, '<span class="exp">대상 아님</span>', '<span class="exp">-</span>']);
      }
      const todo = mine.filter(r => !matched.has(r.name) && !M.nt[r.name])
        .sort((a, b) => (b.joined || '').localeCompare(a.joined || ''));
      for (const r of todo) {
        let [e, mk] = expInfo(r.status, r.name, r.team);
        if (e === '-' && base && (r.joined || '') > base) mk = `연차 정보 없음 (${base.replace(/-/g, '.')} 이후 입사)`;
        const j = r.joined ? `<span class="exp"> · 입사 ${r.joined.replace(/-/g, '.')}</span>` : '';
        rows.push(['-', who(r.name, r.title, r.status) + j, '<span class="todo">매칭 필요</span>', expCell(e, mk)]);
      }
      out[t.t] = '<div class="tw"><table><thead><tr><th>직무</th><th>구성원</th><th>레벨</th><th>기대 레벨</th></tr></thead><tbody>' +
        rows.map(r => '<tr>' + r.map(c => `<td>${c}</td>`).join('') + '</tr>').join('') + '</tbody></table></div>';
    }
    return { html: out, members: ms };
  }

  // 바뀐 내용 (위키 팀 페이지와 관련 있는 사람만): old/new = hr 배열
  function diff(M, oldHr, newHr) {
    const C = ctx(M), LEAD = new Set(M.lead_t);
    const matched = new Set(M.members.map(m => m.n));
    const label = r => r ? [r.biz, r.sil, r.team].filter(Boolean).join(' ') : '';
    const pick = hr => {
      const o = {};
      for (const r of hr) if (!o[r.name] || (ACTIVE(r.status) && !ACTIVE(o[r.name].status))) o[r.name] = r;
      return o;
    };
    const A = pick(oldHr), B = pick(newHr);
    const rel = n => matched.has(n) || [A[n], B[n]].some(r => r && ACTIVE(r.status) && C.exactOf(r));
    const res = { moved: [], joined: [], left: [], leave: [], back: [], title: [], missing: [], noPage: [], levelMoved: 0 };
    for (const n of new Set([...Object.keys(A), ...Object.keys(B)])) {
      if (!rel(n)) continue;
      const a = A[n], b = B[n], lv = matched.has(n) ? ' [레벨 있음]' : '';
      if (!b) { if (a && ACTIVE(a.status)) res.missing.push(`${n} (${label(a)})${lv}`); continue; }
      if (!a || !ACTIVE(a.status)) {
        if (ACTIVE(b.status) && b.team) res.joined.push(`${n} → ${label(b)}${b.joined ? ' · 입사 ' + b.joined.replace(/-/g, '.') : ''}${lv}`);
        continue;
      }
      if (b.status === '퇴직') { res.left.push(`${n} (${label(a)})${lv}`); continue; }
      if (label(a) !== label(b)) {
        res.moved.push(`${n}: ${label(a)} → ${label(b)}${lv}`);
        if (lv) res.levelMoved++;
      }
      if (a.status === '재직' && b.status === '휴직') res.leave.push(`${n} (${label(b)})`);
      if (a.status === '휴직' && b.status === '재직') res.back.push(`${n} (${label(b)})${lv}`);
      if (a.title !== b.title && (LEAD.has(a.title) || LEAD.has(b.title))) res.title.push(`${n} (${label(b)}): ${a.title || '-'} → ${b.title || '-'}`);
    }
    for (const m of memberState(M, C, newHr)) if (ACTIVE(m.cur.st) && m.cur.inFile && !m.cur.p) res.noPage.push(`${m.n} ${m.job} ${m.lv} → ${label(m.cur.r)}`);
    return res;
  }

  // 빌드 때 상태(기준선): 팀 명단 + 레벨 매칭 구성원
  function baseline(M) {
    const hr = M.roster.map(r => ({ ...r }));
    const seen = new Set(hr.map(r => r.name));
    for (const m of M.members) if (!seen.has(m.n)) { seen.add(m.n); hr.push({ name: m.n, status: m.st, biz: m.b, hq: m.hq, sil: m.sil, team: m.t, title: m.ti, joined: '' }); }
    return hr;
  }

  g.WikiRoster = { parseCSV, hrFromRows, render, diff, baseline };
})(typeof window !== 'undefined' ? window : globalThis);
