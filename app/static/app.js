// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Rüstem Duru
// Small dependency-free client script (CSP: 'self' only). UI strings come from the #i18n JSON block.
"use strict";

let T = {};
try { T = JSON.parse(document.getElementById("i18n").textContent); } catch (e) { T = {}; }
const tr = (k, n) => (T[k] || k).replace("{n}", n);

// Every JSON call goes through here. Long operations (rule deployment, connection test, incident draft,
// what-if) answer 202 with a background job; api() then polls the job until it ends, so no reverse-proxy
// timeout can cut the operation off. onProgress receives the job (steps so far, elapsed seconds).
async function api(url, method = "POST", body, onProgress) {
  let r;
  try {
    r = await fetch(url, {
      method, headers: { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin",
    });
  } catch (e) { throw new Error(tr("job_lost")); }
  const data = await r.json().catch(() => null);
  if (!r.ok) {
    // a gateway error page (HTML) from oauth2-proxy / ingress / Kong — not an answer from the application
    if (!data && [502, 503, 504].includes(r.status)) throw new Error(tr("job_proxy", r.status));
    throw new Error((data && (data.detail || data.error)) || `HTTP ${r.status}`);
  }
  if (r.status === 202 && data && data.job && data.poll) return followJob(data, onProgress);
  return data || {};
}

async function followJob(job, onProgress) {
  const t0 = Date.now();
  let misses = 0;
  for (;;) {
    if (onProgress) onProgress(job, Math.round((Date.now() - t0) / 1000));
    if (job.state === "done") return job.result;
    if (job.state === "error") throw new Error(job.error || tr("error"));
    await new Promise(res => setTimeout(res, 1500));
    try {
      const r = await fetch(job.poll, { credentials: "same-origin" });
      if (r.status === 404) { const d = await r.json().catch(() => ({})); throw new Error(d.detail || tr("job_lost")); }
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      job = await r.json(); misses = 0;
    } catch (e) {
      // the job keeps running on the server: ride out restarts of the proxy or short network drops
      if (/^HTTP |Failed|NetworkError|fetch/i.test(e.message) && ++misses < 40) continue;
      throw e.message.startsWith("HTTP ") ? new Error(tr("job_lost")) : e;
    }
  }
}

function poll(env, runId, el, reload) {
  const tick = async () => {
    try {
      const s = await api(`/api/e/${env}/r/${runId}/status`, "GET");
      if (s.status === "done" || s.status === "error") {
        if (reload) { location.reload(); return; }
        el.innerHTML = s.status === "done"
          ? `${escapeHtml(tr("done"))} <a href="/e/${env}/r/${runId}">${escapeHtml(tr("open"))}</a>`
          : `${escapeHtml(tr("error"))} ${escapeHtml(s.error || "")}`;
        document.querySelectorAll(`[data-run="${env}"]`).forEach(b => { b.disabled = false; b.textContent = tr("now"); });
        return;
      }
      el.textContent = "⏳ " + (s.stage || tr("starting")) + "…";
    } catch (e) { el.textContent = tr("status_fail") + " " + e.message; }
    setTimeout(tick, 2500);
  };
  tick();
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

document.addEventListener("DOMContentLoaded", () => {
  // histogram bar heights (CSP forbids inline style attributes)
  document.querySelectorAll(".hist .bar[data-h]").forEach(b => { b.style.height = b.dataset.h + "%"; });
  document.querySelectorAll("[data-w]").forEach(b => { b.style.width = b.dataset.w + "%"; });
  document.querySelectorAll("[data-ah]").forEach(b => { b.style.height = b.dataset.ah + "%"; });
  document.querySelectorAll("select[data-autosubmit]").forEach(s => s.addEventListener("change", () => s.form.submit()));

  // start a run
  document.querySelectorAll("[data-run]").forEach(btn => btn.addEventListener("click", async () => {
    const env = btn.dataset.run;
    const hoursSel = btn.dataset.hoursFrom && document.getElementById(btn.dataset.hoursFrom);
    const hours = hoursSel && hoursSel.value ? parseInt(hoursSel.value, 10) : null;
    btn.disabled = true; btn.textContent = tr("running");
    const el = document.querySelector(`[data-runstate="${env}"]`);
    try {
      const r = await api(`/api/e/${env}/run`, "POST", { hours });
      poll(env, r.run_id, el, false);
    } catch (e) { el.textContent = tr("failed_start") + " " + e.message; btn.disabled = false; btn.textContent = tr("now"); }
  }));
  // AI round without an API key: download the brief, then the report page waits for the pasted answer
  document.querySelectorAll("[data-external]").forEach(btn => btn.addEventListener("click", async () => {
    const env = btn.dataset.external, label = btn.textContent;
    const hoursSel = btn.dataset.hoursFrom && document.getElementById(btn.dataset.hoursFrom);
    const hours = hoursSel && hoursSel.value ? parseInt(hoursSel.value, 10) : null;
    btn.disabled = true; btn.textContent = btn.dataset.busy;
    const el = document.querySelector(`[data-runstate="${env}"]`);
    try {
      const r = await fetch(`/api/e/${env}/external/start`, { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hours }) });
      if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.detail || `HTTP ${r.status}`); }
      const run = r.headers.get("X-Occultera-Run");
      const url = URL.createObjectURL(await r.blob());
      const a = Object.assign(document.createElement("a"), { href: url, download: `occultera-${run}.md` });
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
      location.href = `/e/${env}/r/${run}`;
    } catch (e) { el.textContent = tr("failed_start") + " " + e.message; btn.disabled = false; btn.textContent = label; }
  }));
  document.querySelectorAll("[data-ext-answer]").forEach(box => {
    const ta = box.querySelector("textarea"), out = box.querySelector("[data-out]"), btn = box.querySelector("button");
    box.querySelector("input[type=file]").addEventListener("change", async ev => {
      const f = ev.target.files[0]; if (f) ta.value = await f.text();
    });
    btn.addEventListener("click", async () => {
      const label = btn.textContent; btn.disabled = true; btn.textContent = btn.dataset.busy;
      try { await api(box.dataset.extAnswer, "POST", { text: ta.value }); location.reload(); }
      catch (e) { out.textContent = tr("error") + " " + e.message; btn.disabled = false; btn.textContent = label; }
    });
  });
  document.querySelectorAll("[data-poll]").forEach(el => poll(el.dataset.runstate, el.dataset.poll, el, !!el.dataset.reload));

  // cluster pulse: AI explanation of the firing alerts (a background job; the answer is server-rendered markdown)
  document.querySelectorAll("[data-explain]").forEach(btn => btn.addEventListener("click", async () => {
    const out = document.querySelector("[data-explain-out]");
    const label = btn.textContent;
    btn.disabled = true; btn.textContent = tr("pl_working");
    try {
      const r = await api(btn.dataset.explain, "POST");
      out.innerHTML = r.html || "";
    } catch (e) { out.textContent = tr("error") + " " + e.message; }
    btn.disabled = false; btn.textContent = label;
  }));

  // finding feedback
  document.querySelectorAll("[data-finding]").forEach(box => {
    box.querySelector("[data-save]").addEventListener("click", async () => {
      const out = box.querySelector(".saved");
      const body = {};
      box.querySelectorAll("[data-k]").forEach(i => body[i.dataset.k] = i.value);
      try {
        const r = await api(box.dataset.finding, "POST", body);
        out.textContent = r.knowledge_id ? tr("saved_baseline") : tr("saved");
      } catch (e) { out.textContent = tr("error") + " " + e.message; }
    });
  });

  // answer a question
  document.querySelectorAll("[data-answer]").forEach(box => {
    box.querySelector("[data-save]").addEventListener("click", async () => {
      const ta = box.querySelector("textarea");
      try {
        await api(box.dataset.answer, "POST", { answer: ta.value });
        box.outerHTML = `<p class="answer">✓ ${escapeHtml(ta.value)}</p>`;
      } catch (e) { alertInline(box, e.message); }
    });
  });

  // MCP access: personal tokens (app/web/mcp_access.py)
  const mf = document.querySelector("[data-mcp-new]");
  if (mf) mf.addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = new FormData(mf);
    try {
      const r = await api("/api/mcp/tokens", "POST",
        { name: f.get("name"), scope: f.get("scope"), days: parseInt(f.get("days"), 10) });
      const box = document.querySelector("[data-mcp-result]");
      box.querySelector('[data-snip="token"]').textContent = r.token;
      Object.entries(r.snippets || {}).forEach(([k, v]) => {
        const el = box.querySelector(`[data-snip="${k}"]`);
        if (el) el.textContent = v;
      });
      box.hidden = false;
      mf.reset();
      box.scrollIntoView({ behavior: "smooth" });
    } catch (e) { alertInline(mf, e.message); }
  });
  document.querySelectorAll("[data-mcp-revoke]").forEach(b => b.addEventListener("click", async () => {
    if (!confirm(b.dataset.confirm || tr("sure"))) return;
    try { await api(`/api/mcp/tokens/${b.dataset.mcpRevoke}/revoke`, "POST"); location.reload(); }
    catch (e) { alertInline(b.parentElement, e.message); }
  }));

  // copy code
  document.querySelectorAll("[data-copy-prev]").forEach(b => b.addEventListener("click", () => {
    copyText(b.previousElementSibling.textContent, b);
  }));

  // copy a finding / question as plain text
  document.querySelectorAll("[data-copy-text]").forEach(b => b.addEventListener("click", () => {
    copyText(b.dataset.copyText, b);
  }));

  // knowledge base
  const kf = document.querySelector("[data-kadd]");
  if (kf) kf.addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = new FormData(kf);
    const ids = (f.get("rule_ids") || "").split(",").map(s => s.trim()).filter(Boolean);
    try {
      await api(kf.dataset.kadd, "POST", { kind: f.get("kind"), title: f.get("title"), body: f.get("body"), rule_ids: ids });
      location.reload();
    } catch (e) { alertInline(kf, e.message); }
  });
  // knowledge import (YAML) — preview first, then import
  document.querySelectorAll("[data-noise-mode]").forEach(b => b.addEventListener("click", async () => {
    const row = b.closest("[data-noise]");
    b.disabled = true;
    try {
      const k = await api(row.dataset.noise, "POST", { rule_id: row.dataset.rule, mode: b.dataset.noiseMode });
      b.replaceWith(Object.assign(document.createElement("a"), {
        href: location.pathname.replace(/\/noise$/, "/k") + (b.dataset.noiseMode === "skeleton" ? "?kind=rule_draft" : "?kind=request"),
        textContent: "✓ " + tr("nm_done"), className: "small" }));
    } catch (e) {
      b.disabled = false;
      const err = Object.assign(document.createElement("div"), { className: "small bad", textContent: e.message });
      b.after(err);
    }
  }));

  const ki = document.querySelector("[data-kimport]");
  if (ki) {
    const fileIn = ki.querySelector("[data-kfile]");
    fileIn.addEventListener("change", async () => {
      if (fileIn.files[0]) {
        ki.querySelector("textarea").value = await fileIn.files[0].text();
        ki.querySelector("[name=filename]").value = fileIn.files[0].name;
      }
    });
    ki.addEventListener("submit", async ev => {
      ev.preventDefault();
      const f = new FormData(ki), out = ki.querySelector(".kimport-out");
      const dry = f.get("dry_run") === "on";
      try {
        const r = await api(ki.dataset.kimport, "POST", { text: f.get("text"), update: f.get("update") === "on",
                                                           dry_run: dry, filename: f.get("filename") || "" });
        out.innerHTML = (dry ? `<b>${escapeHtml(tr("kb_io_dry"))}:</b> ` : "")
          + escapeHtml(tr("kb_io_result").replace("{added}", r.added).replace("{updated}", r.updated)
                       .replace("{skipped}", r.skipped).replace("{errors}", r.errors.length))
          + (r.errors.length ? `<ul class="bad">${r.errors.map(e => `<li>${escapeHtml(e)}</li>`).join("")}</ul>` : "");
        if (!dry && (r.added || r.updated)) setTimeout(() => location.reload(), 1500);
      } catch (e) { out.innerHTML = `<p class="bad">${escapeHtml(e.message)}</p>`; }
    });
  }

  document.querySelectorAll("[data-k]").forEach(card => {
    if (card.tagName !== "ARTICLE") return;
    const url = card.dataset.k;
    card.querySelectorAll("[data-set]").forEach(b => b.addEventListener("click", async () => {
      await api(url, "POST", { status: b.dataset.set }); location.reload();
    }));
    // rule drafts: commands / deploy / remove
    const out = card.querySelector(".rd-out");
    const show = html => { out.hidden = false; out.innerHTML = html; };
    const listHtml = (cls, title, items) => items && items.length
      ? `<div class="${cls}"><b>${escapeHtml(title)}</b><ul>${items.map(x => `<li>${escapeHtml(x)}</li>`).join("")}</ul></div>` : "";
    const rep = card.querySelector("[data-copy-report]");
    if (rep) rep.addEventListener("click", () => copyText(cardReport(card), rep));
    const stepsHtml = rec => `<ul class="steps">${(rec.steps || []).map(s =>
      `<li class="${s.ok ? "ok" : "bad"}">${s.ok ? "✓" : "✗"} ${escapeHtml(s.step)} ${escapeHtml(s.detail || "")}</li>`).join("")}</ul>`
      + (rec.error ? `<p class="bad">${escapeHtml(rec.error)}</p>` : "");
    const progress = (job, secs) => {
      if (job.state !== "running") return;
      show(`<p>⏳ ${escapeHtml(tr("rd_working"))} <span class="muted">${escapeHtml(tr("job_elapsed", secs))}</span></p>`
        + stepsHtml({ steps: job.progress }));
    };
    const cmds = card.querySelector("[data-cmds]");
    if (cmds) cmds.addEventListener("click", async () => {
      cmds.disabled = true;
      try {
        const v = await api(url + "/rule", "GET");
        show(listHtml("bad", tr("rd_errors"), v.analysis.errors) + listHtml("warn", tr("rd_risky"), v.analysis.risky)
          + (v.deploy_enabled ? "" : `<p class="muted">${escapeHtml(tr("rd_disabled"))}</p>`)
          + `<p class="muted">${escapeHtml(tr("rd_cmds_note"))}</p><pre class="code">${escapeHtml(v.commands)}</pre>`
          + `<button class="btn small" data-copy-out>${escapeHtml(tr("copy"))}</button>`);
        out.querySelector("[data-copy-out]").addEventListener("click", ev => copyText(v.commands, ev.target));
      } catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); }
      cmds.disabled = false;
    });
    const wi = card.querySelector("[data-whatif]");
    if (wi) wi.addEventListener("click", async () => {
      wi.disabled = true;
      show(`<p class="muted">${escapeHtml(tr("wi_working"))}</p>`);
      try {
        const v = await api(url + "/whatif?days=14", "GET");
        if (!v.ok) { show(listHtml("bad", tr("rd_errors"), v.errors)); wi.disabled = false; return; }
        const n = x => Number(x || 0).toLocaleString();
        const pairs = a => (a || []).filter(x => x[0]).map(x => `${escapeHtml(x[0])} (${n(x[1])})`).join(", ") || "—";
        show(v.rules.map(r => {
          if (r.note) return `<p><b>${escapeHtml(r.id)}</b>: ${escapeHtml(r.note)}</p>`;
          const lvls = Object.entries(r.parent_levels || {}).map(([k, c]) => `L${k}: ${n(c)}`).join(" · ");
          const lost = r.high_before && !r.high_after;
          return `<div class="whatif"><b>${escapeHtml(tr("wi_title").replace("{id}", r.id).replace("{days}", v.days))}</b>
            <table class="tbl"><tbody>
            <tr><td>${escapeHtml(tr("wi_parent"))} (${escapeHtml((r.parents || []).join(", "))})</td><td>${n(r.parent_events)} · ${lvls}</td></tr>
            <tr><td>${escapeHtml(tr("wi_matched"))}</td><td><b>${n(r.estimated)}</b> (${n(r.per_day)}/${escapeHtml(tr("wi_day"))}, %${Math.round((r.share || 0) * 1000) / 10})
              ${r.exact ? "" : `<span class="muted">· ${escapeHtml(tr("wi_sample").replace("{s}", n(r.sampled)))}</span>`}</td></tr>
            <tr><td>${escapeHtml(tr("wi_level"))}</td><td>→ L${escapeHtml(String(r.new_level ?? "?"))}</td></tr>
            <tr class="${lost ? "bad" : ""}"><td>${escapeHtml(tr("wi_high").replace("{l}", r.high_level))}</td><td>${n(r.high_before)} → ${n(r.high_after)}</td></tr>
            <tr><td>${escapeHtml(tr("wi_agents"))}</td><td>${pairs(r.top_agents)}</td></tr>
            <tr><td>${escapeHtml(tr("wi_ips"))}</td><td>${pairs(r.top_srcips)}</td></tr>
            <tr><td>${escapeHtml(tr("wi_locs"))}</td><td>${pairs(r.top_locations)}</td></tr>
            </tbody></table>
            ${(r.examples || []).length ? `<b>${escapeHtml(tr("wi_ex"))}</b><pre class="code">${escapeHtml(r.examples.join("\n"))}</pre>` : ""}
            ${(r.unmatched_examples || []).length ? `<b>${escapeHtml(tr("wi_unex"))}</b><pre class="code">${escapeHtml(r.unmatched_examples.join("\n"))}</pre>` : ""}
            ${(r.not_evaluated || []).length ? `<p class="warn">${escapeHtml(tr("wi_skipped"))}: ${escapeHtml(r.not_evaluated.join(", "))}</p>` : ""}
            </div>`;
        }).join("") + `<p class="muted">${escapeHtml(tr("wi_note"))}</p>`);
      } catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); }
      wi.disabled = false;
    });
    const ver = card.querySelector("[data-verify]");
    if (ver) ver.addEventListener("click", async () => {
      ver.disabled = true;
      try { await api(url + "/verify", "POST"); location.reload(); }
      catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); ver.disabled = false; }
    });
    const pro = card.querySelector("[data-promote]");
    if (pro) pro.addEventListener("click", async () => {
      pro.disabled = true;
      let p;
      try { p = await api(url + "/promote", "GET"); } catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); pro.disabled = false; return; }
      const blocks = [["pr_block", p.block], ["pr_script", p.script]];
      if (p.catalog_file) blocks.push(["pr_catalog", p.catalog_md]);
      show(`<div class="promo">${listHtml("bad", tr("rd_errors"), p.errors)}
        <b>${escapeHtml(tr("pr_steps"))}</b><ol>${p.steps.map(x => `<li>${escapeHtml(x)}</li>`).join("")}</ol>
        ${blocks.map(([k, v], i) => `<details ${i === 1 ? "open" : ""}><summary>${escapeHtml(tr(k))}</summary>
          <pre class="code">${escapeHtml(v)}</pre><button class="btn small" data-pcopy="${i}">${escapeHtml(tr("copy"))}</button></details>`).join("")}
        <div class="row"><button class="btn small primary" data-pdone ${p.still_deployed ? "disabled" : ""}>${escapeHtml(tr("pr_mark"))}</button>
        ${p.still_deployed ? `<span class="small muted">${escapeHtml(tr("pr_remove_first"))}</span>` : ""}</div></div>`);
      out.querySelectorAll("[data-pcopy]").forEach(b => b.addEventListener("click", () => copyText(blocks[+b.dataset.pcopy][1], b)));
      const done = out.querySelector("[data-pdone]");
      done.addEventListener("click", async () => {
        if (!confirm(tr("pr_mark_confirm"))) return;
        try { await api(url + "/promoted", "POST"); location.reload(); } catch (e) { alertInline(out, e.message); }
      });
      pro.disabled = false;
    });
    const dep = card.querySelector("[data-deploy]");
    if (dep) dep.addEventListener("click", async () => {
      let v;
      try { v = await api(url + "/rule", "GET"); } catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); return; }
      const a = v.analysis;
      if (a.errors.length) { show(listHtml("bad", tr("rd_errors"), a.errors)); return; }
      let confirmText = "";
      if (a.risky.length) {
        confirmText = prompt(tr("rd_type_ids").replace("{reasons}", a.risky.join("\n")).replace("{ids}", a.ids.join(",")));
        if (confirmText === null) return;
      } else if (!confirm(tr("rd_confirm").replace("{file}", v.file))) return;
      card.querySelectorAll("button").forEach(b => b.disabled = true);
      show(`<p>⏳ ${escapeHtml(tr("rd_working"))}</p>`);
      try {
        const rec = await api(url + "/deploy", "POST", { confirm: confirmText }, progress);
        show(stepsHtml(rec));
        setTimeout(() => location.reload(), rec.state === "deployed" ? 2500 : 8000);
      } catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); card.querySelectorAll("button").forEach(b => b.disabled = false); }
    });
    const und = card.querySelector("[data-undeploy]");
    if (und) und.addEventListener("click", async () => {
      let v;
      try { v = await api(url + "/rule", "GET"); } catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); return; }
      if (!confirm(tr("rd_unconfirm").replace("{file}", v.file))) return;
      card.querySelectorAll("button").forEach(b => b.disabled = true);
      show(`<p>⏳ ${escapeHtml(tr("rd_working"))}</p>`);
      try { const rec = await api(url + "/undeploy", "POST", undefined, progress); show(stepsHtml(rec)); setTimeout(() => location.reload(), 2500); }
      catch (e) { show(`<p class="bad">${escapeHtml(e.message)}</p>`); card.querySelectorAll("button").forEach(b => b.disabled = false); }
    });

    if (card.querySelector("[data-deploying]")) {
      const watch = async () => {
        try { const v = await api(url + "/rule", "GET"); if (!v.deploy || v.deploy.state !== "running") { location.reload(); return; } }
        catch (e) { /* keep watching */ }
        setTimeout(watch, 3000);
      };
      setTimeout(watch, 3000);
    }

    const del = card.querySelector("[data-del]");
    if (del) del.addEventListener("click", async () => {
      if (del.dataset.confirm !== "1") { del.dataset.confirm = "1"; del.textContent = tr("sure"); return; }
      await api(url, "DELETE"); card.remove();
    });
    const ed = card.querySelector("[data-edit]");
    if (ed) ed.addEventListener("click", () => {
      const t = card.querySelector(".ktitle");
      const form = document.createElement("div");
      form.className = "kform";
      const xmlPre = card.querySelector("pre.code"), isDraft = !!card.querySelector(".rd-out");
      const yaml = !!xmlPre && xmlPre.dataset.fmt === "yaml";
      form.innerHTML = `<input value="${escapeHtml(t.textContent)}"><textarea rows="5" data-body></textarea>`
        + (isDraft ? `<label class="small muted">${yaml ? "Rule (YAML, Wazuh 5.x)" : "Rule XML"}</label><textarea rows="10" class="mono" data-xml></textarea>` : "")
        + `<div class="row"><button class="btn small primary">${escapeHtml(tr("save"))}</button></div>`;
      fetchBody(card, form.querySelector("[data-body]"));
      if (isDraft) form.querySelector("[data-xml]").value = xmlPre ? xmlPre.textContent.trim() : "";
      card.appendChild(form); ed.disabled = true;
      form.querySelector("button").addEventListener("click", async () => {
        const data = { title: form.querySelector("input").value, body: form.querySelector("[data-body]").value };
        if (isDraft) data[yaml ? "rule" : "xml"] = form.querySelector("[data-xml]").value;
        try { await api(url, "POST", data); location.reload(); } catch (e) { alertInline(form, e.message); }
      });
    });
  });

  // incident record drafts
  document.querySelectorAll("[data-incident]").forEach(box => {
    const url = box.dataset.incident, md = box.querySelector(".inc-md"), area = box.querySelector(".inc-box");
    const render = () => {
      area.hidden = false;
      area.innerHTML = `<textarea rows="22" class="mono">${escapeHtml(md.value)}</textarea>
        <div class="row small"><button class="btn small primary" data-inc-save>${escapeHtml(tr("save"))}</button>
        <button class="btn small" data-inc-copy>${escapeHtml(tr("copy"))}</button>
        <button class="btn small" data-inc-dl>${escapeHtml(tr("inc_download"))}</button>
        <button class="btn small" data-inc-regen>${escapeHtml(tr("inc_regen"))}</button>
        ${box.dataset.zammad === "1" ? `<button class="btn small" data-inc-ticket="zammad">${escapeHtml(tr("inc_ticket"))}</button>` : ""}
        ${box.dataset.jira === "1" ? `<button class="btn small" data-inc-ticket="jira">${escapeHtml(tr("inc_ticket_jira"))}</button>` : ""}
        <span class="small muted inc-msg"></span></div>`;
      const ta = area.querySelector("textarea"), msg = area.querySelector(".inc-msg");
      area.querySelector("[data-inc-save]").addEventListener("click", async () => {
        try { await api(url + "/save", "POST", { md: ta.value }); md.value = ta.value; msg.textContent = tr("saved"); }
        catch (e) { msg.textContent = e.message; }
      });
      area.querySelector("[data-inc-copy]").addEventListener("click", ev => copyText(ta.value, ev.target));
      area.querySelector("[data-inc-dl]").addEventListener("click", () => {
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([ta.value], { type: "text/markdown" }));
        a.download = box.dataset.file; a.click(); URL.revokeObjectURL(a.href);
      });
      area.querySelector("[data-inc-regen]").addEventListener("click", () => generate());
      area.querySelectorAll("[data-inc-ticket]").forEach(tk => tk.addEventListener("click", async () => {
        tk.disabled = true;
        try {
          const t = await api(url + "/ticket", "POST", { md: ta.value, provider: tk.dataset.incTicket });
          msg.innerHTML = `<a href="${escapeHtml(t.url)}" target="_blank" rel="noopener">#${escapeHtml(String(t.number))}</a>`;
        } catch (e) { msg.textContent = e.message; tk.disabled = false; }
      }));
    };
    const generate = async () => {
      area.hidden = false; area.innerHTML = `<p class="small">⏳ ${escapeHtml(tr("inc_working"))}</p>`;
      try { const r = await api(url, "POST"); md.value = r.md; box.dataset.file = r.id + ".md"; render(); }
      catch (e) { area.innerHTML = `<p class="bad small">${escapeHtml(e.message)}</p>`; }
    };
    box.querySelector("[data-inc-open]").addEventListener("click", () => {
      if (!area.hidden) { area.hidden = true; return; }
      md.value ? render() : generate();
    });
  });

  // recommendation inbox: one decision applies to every occurrence, then the next item
  const card = document.getElementById("inbox");
  if (card) card.querySelectorAll("[data-status]").forEach(b => b.addEventListener("click", async () => {
    const out = card.querySelector(".saved");
    card.querySelectorAll("button").forEach(x => x.disabled = true);
    try {
      await api(card.dataset.act, "POST", { refs: JSON.parse(card.dataset.refs), user_status: b.dataset.status,
                                            user_note: card.querySelector("[data-note]").value });
      location.href = card.dataset.next;   // the same index now shows the next item
    } catch (e) { out.textContent = tr("error") + " " + e.message; card.querySelectorAll("button").forEach(x => x.disabled = false); }
  }));

  // connection test
  document.querySelectorAll("[data-check]").forEach(btn => btn.addEventListener("click", async () => {
    const box = document.getElementById("checks");
    btn.disabled = true; btn.textContent = tr("testing"); box.hidden = false; box.textContent = tr("testing");
    try {
      const r = await api(`/api/e/${btn.dataset.check}/check`, "POST");
      box.innerHTML = "<ul class='checklist'>" + r.results.map(x =>
        `<li class="${x.ok ? "ok" : "bad"}"><b>${escapeHtml(x.ok ? tr("ok") : tr("fail"))}</b> ${escapeHtml(x.label)} — <span class="small">${escapeHtml(x.detail)}</span></li>`).join("") + "</ul>";
    } catch (e) { box.textContent = tr("error") + " " + e.message; }
    btn.disabled = false; btn.textContent = tr("test");
  }));

  // Connections page: test, then show the page's new state; runs by itself when the last test is old (without AI)
  document.querySelectorAll("[data-connections]").forEach(btn => {
    const label = btn.textContent;
    const run = async (quick) => {
      btn.disabled = true; btn.textContent = tr("testing");
      try {
        await api(`/api/e/${btn.dataset.connections}/check${quick ? "?quick=true" : ""}`, "POST");
        const page = new DOMParser().parseFromString(await (await fetch(location.href, { credentials: "same-origin" })).text(), "text/html");
        const now = document.getElementById("connections"), next = page.getElementById("connections");
        if (now && next) now.replaceWith(next);
        btn.textContent = label;
      } catch (e) { btn.textContent = label; alertInline(btn, tr("error") + " " + e.message); }
      btn.disabled = false;
    };
    btn.addEventListener("click", () => run(false));
    if ("auto" in btn.dataset) run(true);
  });

  // detection test: start one, and look for the marker every 20 s while a result is open
  document.querySelectorAll("[data-detect]").forEach(box => {
    const host = box.querySelector("#dt-host");
    box.querySelectorAll("[data-detect-start]").forEach(b => b.addEventListener("click", async () => {
      b.disabled = true;
      try {
        await api(box.dataset.detect, "POST", { test: b.dataset.detectStart, host: host.value,
          title: box.querySelector("[data-dt-title]").value, marker: box.querySelector("[data-dt-marker]").value });
        location.href = `${location.pathname}?host=${encodeURIComponent(host.value)}`;
      } catch (e) { alertInline(b, tr("error") + " " + e.message); b.disabled = false; }
    }));
  });
  const waiting = [...document.querySelectorAll("[data-detect-wait]")];
  if (waiting.length) setInterval(async () => {
    if (document.hidden) return;
    const r = await Promise.all(waiting.map(w => api(w.dataset.detectWait, "POST").catch(() => null)));
    if (r.some(x => x && x.status !== "waiting")) location.reload();
  }, 20000);

  // About: is there a newer version, now
  document.querySelectorAll("[data-update-check]").forEach(b => b.addEventListener("click", async () => {
    const out = document.querySelector("[data-update-out]");
    b.disabled = true; out.textContent = tr("testing");
    try {
      const r = await api("/api/settings/update-check", "POST");
      if (r.newer.length) { location.hash = "update"; location.reload(); return; }
      out.textContent = r.message;
    } catch (e) { out.textContent = e.message; }
    b.disabled = false;
  }));

  // notification test
  document.querySelectorAll("[data-notify-test]").forEach(btn => btn.addEventListener("click", async () => {
    const box = document.getElementById("checks");
    btn.disabled = true; box.hidden = false; box.textContent = tr("testing");
    try {
      const r = await api(`/api/e/${btn.dataset.notifyTest}/notify-test`, "POST");
      box.innerHTML = r.results.length ? "<ul class='checklist'>" + r.results.map(x =>
        `<li class="${x.ok ? "ok" : "bad"}"><b>${escapeHtml(x.ok ? tr("ok") : tr("fail"))}</b> ${escapeHtml(x.channel)} — <span class="small">${escapeHtml(x.detail)}</span></li>`).join("") + "</ul>"
        : escapeHtml(r.message || "");
    } catch (e) { box.textContent = tr("error") + " " + e.message; }
    btn.disabled = false;
  }));
});

function fetchBody(card, ta) { const raw = card.querySelector(".kraw"); ta.value = raw ? raw.value : ""; }

function alertInline(el, msg) {
  let p = el.querySelector(".err");
  if (!p) { p = document.createElement("p"); p.className = "err small"; el.appendChild(p); }
  p.textContent = msg;
}

// plain-text report of a knowledge card (to paste into a ticket)
function cardReport(card) {
  const t = sel => { const e = card.querySelector(sel); return e ? e.innerText.trim() : ""; };
  const lines = [t(".ktitle"), Array.from(card.querySelectorAll(".row .pill")).map(p => p.innerText.trim()).join(" · ")];
  const body = card.querySelector(".kraw"); if (body && body.value.trim()) lines.push("", body.value.trim());
  card.querySelectorAll(":scope > p.small").forEach(p => lines.push("", p.innerText.trim()));
  const steps = Array.from(card.querySelectorAll("ul.steps li")).map(li => li.innerText.trim());
  const out = card.querySelector(".rd-out");
  if (out && !out.hidden && out.innerText.trim()) lines.push("", out.innerText.trim());
  else if (steps.length) lines.push("", ...steps);
  const xml = card.querySelector("pre.code");
  if (xml) lines.push("", "```" + (xml.dataset.fmt === "yaml" ? "yaml" : "xml"), xml.textContent.trim(), "```");
  return lines.filter((x, i) => x || lines[i - 1]).join("\n");
}

let liveRegion;
function announce(msg) {
  if (!liveRegion) {
    liveRegion = document.createElement("div");
    liveRegion.className = "sr-only";
    liveRegion.setAttribute("role", "status");
    liveRegion.setAttribute("aria-live", "polite");
    document.body.appendChild(liveRegion);
  }
  liveRegion.textContent = "";
  setTimeout(() => { liveRegion.textContent = msg; }, 30);
}

function copyText(text, btn) {
  const done = ok => {
    announce(tr(ok ? "copied" : "copy_failed"));
    if (!btn || !ok) return;
    const o = btn.textContent;
    btn.textContent = tr("copied");
    setTimeout(() => { btn.textContent = o; }, 1500);
  };
  const fallback = () => {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } finally { ta.remove(); }
    done(ok);
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => done(true), fallback);
    return;
  }
  fallback();
}

// ---------------------------------------------------------------- settings / watch / backup (0.10)
function setPath(obj, path, val) {
  const parts = path.split(".");
  let cur = obj;
  parts.slice(0, -1).forEach(p => { cur = cur[p] = cur[p] || {}; });
  cur[parts[parts.length - 1]] = val;
}

function formObject(form) {
  const out = {}, multi = {};
  form.querySelectorAll("[name]").forEach(el => {
    const type = el.dataset.type || "";
    if (type === "multi" || type === "multi-or-null" || type === "times") {
      const m = multi[el.name] = multi[el.name] || { type, vals: [] };
      if (type === "times") { if (el.value) m.vals.push(el.value); } else if (el.checked) m.vals.push(el.value);
      return;
    }
    if (el.type === "radio") { if (el.checked) setPath(out, el.name, el.value); return; }
    if (el.type === "checkbox") { setPath(out, el.name, el.checked); return; }
    if (el.type === "file" || el.type === "password") return;
    let v = el.value;
    if (type === "lines") v = v.split("\n").map(s => s.trim()).filter(Boolean);
    else if (type === "list-or-null") v = v.trim() ? v.split(/[,\s]+/).filter(Boolean) : null;
    else if (el.type === "number") v = type === "float" ? parseFloat(v) : parseInt(v, 10);
    setPath(out, el.name, v);
  });
  Object.entries(multi).forEach(([name, m]) => {
    setPath(out, name, (m.type !== "multi" && !m.vals.length) ? null : m.vals);
  });
  return out;
}

function note(form, msg, bad) {
  const el = form.querySelector(".saved");
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle("err", !!bad);
  announce(msg);
}

function maskProfile(form) {
  const custom = [];
  form.querySelectorAll("[data-custom-rows] tr").forEach(row => {
    const c = {};
    row.querySelectorAll("[data-c]").forEach(i => { c[i.dataset.c] = i.value.trim(); });
    if (c.name || c.pattern) custom.push(c);
  });
  const disabled = [];
  form.querySelectorAll("[data-detector]").forEach(i => { if (!i.checked && !i.disabled) disabled.push(i.dataset.detector); });
  const allow = form.querySelector("[data-allow]").value.split("\n").map(s => s.trim()).filter(Boolean);
  const fields = {};   // field policy: only what differs from the default (the server keeps only that, too)
  form.querySelectorAll("select[data-field]").forEach(s => { if (s.value !== s.dataset.default) fields[s.dataset.field] = s.value; });
  const on = form.querySelector("[data-fields-on]");
  return { custom, allow, disabled, fields, fields_on: !!(on && on.checked) };
}

async function fileB64(file) {
  const buf = new Uint8Array(await file.arrayBuffer());
  let s = "";
  for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
  return btoa(s);
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form[data-settings]").forEach(form => form.addEventListener("submit", async ev => {
    ev.preventDefault();
    try {
      await api(form.dataset.settings, "POST", { [form.dataset.section]: formObject(form) });
      note(form, "✓ " + tr("saved"));
      if (form.dataset.section !== "backup") setTimeout(() => location.reload(), 600);
    } catch (e) { note(form, tr("error") + " " + e.message, true); }
  }));

  document.querySelectorAll("form[data-mask]").forEach(form => {
    const flt = form.querySelector("[data-field-filter]");
    if (flt) flt.addEventListener("input", () => {
      const q = flt.value.trim().toLowerCase();
      form.querySelectorAll("[data-field-row]").forEach(tr => { tr.hidden = !!q && !tr.dataset.fieldRow.toLowerCase().includes(q); });
    });
    const rst = form.querySelector("[data-fields-reset]");
    if (rst) rst.addEventListener("click", () => form.querySelectorAll("select[data-field]").forEach(s => { s.value = s.dataset.default; }));
    const save = async confirmOff => {
      try {
        await api(form.dataset.mask, "POST", { mask: maskProfile(form), confirm: confirmOff });
        note(form, "✓ " + tr("saved"));
        setTimeout(() => location.reload(), 600);
      } catch (e) {
        if (!confirmOff && /^confirm:/.test(e.message)) {
          if (window.confirm(tr("set_confirm_off") + "\n\n" + e.message.replace(/^confirm:\s*/, ""))) return save(true);
          return note(form, "");
        }
        note(form, tr("error") + " " + e.message, true);
      }
    };
    form.addEventListener("submit", ev => { ev.preventDefault(); save(false); });
    const rows = form.querySelector("[data-custom-rows]");
    form.querySelector("[data-row-add]").addEventListener("click", () => {
      const trEl = document.createElement("tr");
      trEl.innerHTML = '<td><input data-c="name" placeholder="x_customer_no" maxlength="26" aria-label="name"></td>'
        + '<td><input data-c="pattern" class="mono" placeholder="CUST-\\d{6}" maxlength="200" aria-label="pattern"></td>'
        + '<td><input data-c="description" maxlength="200" aria-label="description"></td>'
        + '<td><button type="button" class="btn small ghost" data-row-del>✕</button></td>';
      rows.appendChild(trEl);
    });
    rows.addEventListener("click", ev => { if (ev.target.matches("[data-row-del]")) ev.target.closest("tr").remove(); });
    const pv = form.querySelector("[data-preview]");
    pv.addEventListener("click", async () => {
      const out = form.querySelector("[data-preview-out]");
      try {
        const r = await api(pv.dataset.preview, "POST", { text: form.querySelector("[data-preview-in]").value, mask: maskProfile(form) });
        const counts = Object.entries(r.counts).map(([k, n]) => `${k}: ${n}`).join(" · ");
        out.textContent = r.masked + (counts ? "\n\n— " + counts : "");
      } catch (e) { out.textContent = tr("error") + " " + e.message; }
      out.hidden = false;
    });
    const imp = form.querySelector("[data-mask-import]");
    imp.addEventListener("change", async () => {
      if (!imp.files.length) return;
      const text = await imp.files[0].text();
      const send = async confirmOff => {
        try {
          await api(imp.dataset.maskImport, "POST", { text, confirm: confirmOff });
          location.reload();
        } catch (e) {
          if (!confirmOff && /^confirm:/.test(e.message) && window.confirm(tr("set_confirm_off"))) return send(true);
          note(form, tr("error") + " " + e.message, true);
        }
      };
      send(false);
    });
  });

  document.querySelectorAll("[data-suggestion]").forEach(box => box.querySelectorAll("[data-act]").forEach(b =>
    b.addEventListener("click", async () => {
      try {
        await api(box.dataset.suggestion, "POST", { event_id: box.dataset.event, action: b.dataset.act });
        location.reload();
      } catch (e) { note(box, tr("error") + " " + e.message, true); }
    })));

  document.querySelectorAll("[data-post]").forEach(b => b.addEventListener("click", async () => {
    if (b.dataset.confirm && !window.confirm(b.dataset.confirm)) return;
    const host = b.closest(".card, .tools") || document.body;
    b.disabled = true;
    try {
      const r = await api(b.dataset.post, "POST");
      if (r && r.events !== undefined) note(host, tr("set_scan").replace("{n}", r.events));
      setTimeout(() => location.reload(), b.dataset.reload ? 900 : 300);
    } catch (e) { note(host, tr("error") + " " + e.message, true); b.disabled = false; }
  }));

  document.querySelectorAll("select[data-autosubmit-get]").forEach(s => s.addEventListener("change", () => {
    const u = new URL(location.href);
    u.searchParams.delete("page");                       // another list starts at its first page
    if (s.value) u.searchParams.set(s.dataset.autosubmitGet, s.value); else u.searchParams.delete(s.dataset.autosubmitGet);
    location.href = u.toString();
  }));

  document.querySelectorAll("form[data-backup-export]").forEach(form => form.addEventListener("submit", async ev => {
    ev.preventDefault();
    const p1 = form.querySelector("[name=passphrase]").value, p2 = form.querySelector("[name=passphrase2]").value;
    if (p1 !== p2) return note(form, tr("bk_mismatch"), true);
    note(form, tr("bk_working"));
    try {
      const r = await api(form.dataset.backupExport, "POST", {
        passphrase: p1, to_s3: form.querySelector("[name=to_s3]").checked,
        include_runs: form.querySelector("[name=include_runs]").checked });
      const bin = atob(r.data_b64), buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([buf], { type: "application/octet-stream" }));
      a.download = r.filename; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      form.reset();
      note(form, "✓ " + tr("bk_done").replace("{n}", r.bytes.toLocaleString()) + (r.s3 ? " · " + r.s3 : "")
        + (r.s3_error ? " · S3: " + r.s3_error : ""), !!r.s3_error);
    } catch (e) { note(form, tr("error") + " " + e.message, true); }
  }));

  document.querySelectorAll("form[data-backup-import]").forEach(form => {
    const out = form.querySelector("[data-import-out]");
    const real = form.querySelector('[data-dry="0"]');
    form.querySelector("[name=file]").addEventListener("change", () => { real.disabled = true; out.textContent = ""; });
    form.querySelectorAll("[name=mode]").forEach(r => r.addEventListener("change", () => { real.disabled = true; }));
    form.addEventListener("submit", async ev => {
      ev.preventDefault();
      const dry = (ev.submitter && ev.submitter.dataset.dry) !== "0";
      const file = form.querySelector("[name=file]").files[0];
      if (!file) return;
      note(form, tr("bk_working"));
      try {
        const r = await api(form.dataset.backupImport, "POST", {
          data_b64: await fileB64(file), passphrase: form.querySelector("[name=passphrase]").value,
          mode: form.querySelector("[name=mode]:checked").value, dry_run: dry });
        const lines = Object.entries(r.kinds).map(([k, v]) => tr("bk_plan").replace("{kind}", k)
          .replace("{add}", v.add).replace("{change}", v.change).replace("{same}", v.unchanged));
        if (r.rule_drafts_reset) lines.push(tr("bk_reset").replace("{n}", r.rule_drafts_reset));
        if (r.other_env) lines.push(tr("bk_other_env").replace("{env}", r.archive.env));
        out.innerHTML = `<div class="muted">${escapeHtml(r.archive.env_name || "")} · ${escapeHtml(r.archive.created_at || "")} · ${escapeHtml(r.archive.app_version || "")}</div>`
          + lines.map(l => `<div>${escapeHtml(l)}</div>`).join("");
        real.disabled = !dry;
        note(form, dry ? "" : "✓ " + tr("bk_imported"));
        if (!dry) setTimeout(() => location.reload(), 1500);
      } catch (e) { real.disabled = true; note(form, tr("error") + " " + e.message, true); }
    });
  });
});

// Layout: the mobile menu drawer, the remembered environment, the public-demo note, "More" menus and the
// section links of long pages.
document.addEventListener("DOMContentLoaded", () => {
  const body = document.body;
  const toggle = document.querySelector(".navtoggle");
  document.querySelectorAll("[data-nav-toggle]").forEach(b => b.addEventListener("click", () => {
    const open = body.classList.toggle("nav-open");
    if (toggle) toggle.setAttribute("aria-expanded", open ? "true" : "false");
  }));
  document.addEventListener("keydown", e => {
    if (e.key !== "Escape") return;
    body.classList.remove("nav-open");
    document.querySelectorAll("details.menu[open], details.envsw[open], details.abmenu[open]").forEach(d => d.removeAttribute("open"));
  });

  // pages outside an environment (About, MCP access) keep showing the last one in the menu
  if (body.dataset.env) document.cookie = "occ_env=" + encodeURIComponent(body.dataset.env) + "; path=/; max-age=31536000; samesite=lax";

  const strip = document.querySelector("[data-demo-strip]");
  const KEY = "occ_demo_note";
  const store = { get() { try { return localStorage.getItem(KEY); } catch (e) { return null; } },
                  set(v) { try { localStorage.setItem(KEY, v); } catch (e) { /* private mode */ } } };
  if (strip && store.get() === "hidden") strip.hidden = true;
  document.querySelector("[data-demo-close]")?.addEventListener("click", () => { strip.hidden = true; store.set("hidden"); });
  document.querySelector("[data-demo-note]")?.addEventListener("click", () => {
    if (!strip) return;
    strip.hidden = !strip.hidden; store.set(strip.hidden ? "hidden" : "shown");
  });

  // a click outside an open "More" menu or a click on one of its actions closes it
  document.addEventListener("click", e => {
    document.querySelectorAll("details.menu[open]").forEach(d => {
      if (!d.contains(e.target) || e.target.closest(".menu-pop .btn")) d.removeAttribute("open");
    });
    document.querySelectorAll("details.abmenu[open], details.envsw[open]").forEach(d => {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });
  });

  // findings: "expand all", and a link to #<finding id> opens that finding
  document.querySelectorAll("[data-expand-all]").forEach(btn => btn.addEventListener("click", () => {
    const box = document.querySelector(btn.dataset.expandAll);
    const items = box ? [...box.querySelectorAll("details.fitem")] : [];
    const open = !items.every(d => d.open);
    items.forEach(d => { d.open = open; });
    btn.textContent = open ? btn.dataset.labelClose : btn.dataset.labelOpen;
  }));
  const openHash = () => {
    const id = decodeURIComponent(location.hash.slice(1));
    const el = id && document.getElementById(id);
    if (el && el.tagName === "DETAILS") { el.open = true; el.scrollIntoView({ block: "start" }); }
  };
  openHash();

  const sub = document.querySelector("[data-subnav]");
  if (sub && sub.hasAttribute("data-tabs")) {
    // one section at a time; the address keeps the open tab (#watch), so links and reloads land on it
    const links = [...sub.querySelectorAll("a[href^='#']")];
    const ids = links.map(a => a.getAttribute("href").slice(1));
    const owner = id => {          // a tab id, or the tab whose section contains the element with this id
      if (ids.includes(id)) return id;
      const el = id && document.getElementById(id);
      const sec = el && el.closest(ids.map(x => "#" + CSS.escape(x)).join(","));
      return sec ? sec.id : null;
    };
    const show = (id, scroll) => {
      const tab = owner(id) || ids[0];
      ids.forEach(x => { const el = document.getElementById(x); if (el) el.hidden = x !== tab; });
      links.forEach(a => { const on = a.getAttribute("href") === "#" + tab; a.classList.toggle("on", on);
                           a.setAttribute("aria-selected", on ? "true" : "false"); });
      if (scroll) {
        const target = (id && document.getElementById(id)) || sub;
        target.scrollIntoView({ block: "start" });
      }
    };
    sub.setAttribute("role", "tablist");
    links.forEach(a => { a.setAttribute("role", "tab"); a.addEventListener("click", e => {
      e.preventDefault(); const id = a.getAttribute("href").slice(1);
      history.replaceState(null, "", "#" + id); show(id, false);
    }); });
    window.addEventListener("hashchange", () => show(location.hash.slice(1), true));
    const h0 = location.hash.slice(1);
    show(h0, !!h0 && !ids.includes(h0));       // a tab name opens it in place; an anchor inside a tab scrolls to it
  } else if (sub && "IntersectionObserver" in window) {
    const links = new Map([...sub.querySelectorAll("a[href^='#']")].map(a => [a.getAttribute("href").slice(1), a]));
    const seen = new Map();
    const io = new IntersectionObserver(entries => {
      entries.forEach(en => seen.set(en.target.id, en.isIntersecting ? en.boundingClientRect.top : null));
      const vis = [...seen.entries()].filter(([, top]) => top !== null).sort((a, b) => a[1] - b[1]);
      if (!vis.length) return;
      links.forEach(a => a.classList.remove("on"));
      links.get(vis[0][0])?.classList.add("on");
    }, { rootMargin: "-110px 0px -55% 0px" });
    links.forEach((_, id) => { const el = document.getElementById(id); if (el) io.observe(el); });
  }
});

// Settings → Add an environment: run the connection test, show each check and the configuration to paste
document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("[data-wizard]");
  if (!form) return;
  const out = document.querySelector("[data-wiz-out]"), err = form.querySelector("[data-wiz-error]");
  const btn = form.querySelector("button[type=submit]");
  form.addEventListener("submit", async e => {
    e.preventDefault();
    const f = new FormData(form), body = {};
    for (const [k, v] of f.entries()) body[k] = typeof v === "string" ? v.trim() : v;
    body.verify_tls = form.querySelector("[name=verify_tls]").checked;
    err.hidden = true; out.hidden = true;
    const label = btn.textContent; btn.disabled = true; btn.textContent = btn.dataset.busy;
    try {
      const r = await fetch(form.dataset.wizard, { method: "POST", headers: { "Content-Type": "application/json" },
                                                   body: JSON.stringify(body), credentials: "same-origin" });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.detail || r.status);
      const ul = out.querySelector("[data-wiz-steps]");
      ul.innerHTML = j.steps.map(s => `<li class="st-${escapeHtml(s.status)}"><span class="stdot" aria-hidden="true"></span>
        <div><b>${escapeHtml(s.label)}</b> <span class="small muted">${escapeHtml(s.detail)}</span>
        ${s.advice ? `<div class="small adv">${escapeHtml(s.advice)}</div>` : ""}</div></li>`).join("");
      out.querySelectorAll("[data-snip]").forEach(p => { p.textContent = (j.config || {})[p.dataset.snip] || ""; });
      out.querySelector("[data-wiz-ca]").hidden = !(j.config || {}).ca;
      out.querySelector("[data-wiz-taken]").hidden = !j.id_taken;
      out.querySelector("[data-wiz-config]").hidden = !j.ok;
      out.hidden = false;
      out.scrollIntoView({ block: "start" });
    } catch (x) { err.textContent = tr("error") + " " + x.message; err.hidden = false; }
    btn.disabled = false; btn.textContent = label;
  });
});

// Knowledge base → Noise pack: add the ticked entries as proposals
document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("[data-noise-pack]");
  if (!form) return;
  form.addEventListener("submit", async e => {
    e.preventDefault();
    const ids = [...form.querySelectorAll("input[name=ids]:checked")].map(x => x.value);
    const out = form.querySelector("[data-np-out]");
    if (!ids.length) return;
    try {
      const r = await api(form.dataset.noisePack, "POST", { ids });
      out.textContent = "✓ " + r.added;
      setTimeout(() => location.reload(), 800);
    } catch (x) { out.textContent = tr("error") + " " + x.message; }
  });
});


// Wazuh 5.x rules page: "Add exception" — fields from the rule's findings → what would it do → proposal
document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("[data-xform]");
  if (!form) return;
  const base = form.dataset.api;
  const out = form.querySelector("[data-xout]");
  let ruleId = "";
  const selection = () => {
    const sel = {};
    form.querySelectorAll("[data-xval]:checked").forEach(c => {
      const f = c.dataset.xfield;
      sel[f] = sel[f] === undefined ? c.value : [].concat(sel[f], c.value);
    });
    return sel;
  };
  const open = async id => {
    ruleId = id;
    form.hidden = false;
    out.innerHTML = "";
    form.querySelector("[data-xfields]").innerHTML = `<p class="muted">${escapeHtml(tr("rd_working"))}</p>`;
    form.scrollIntoView({ behavior: "smooth" });
    try {
      const s = await api(base + "/suggest", "POST", { rule_id: id });
      const t = s.target;
      form.querySelector("[data-xtarget]").innerHTML = `<p>${escapeHtml(tr("x_target").replace("{title}", t.title || "")
        .replace("{n}", s.total).replace("{d}", s.days))}</p><pre class="code">${escapeHtml(s.rule)}</pre>`;
      form.querySelector("[data-xfields]").innerHTML = s.fields.length ? s.fields.map(f =>
        `<fieldset class="xf"><legend><code>${escapeHtml(f.field)}</code></legend>${f.values.map(v =>
          `<label class="small"><input type="checkbox" data-xval data-xfield="${escapeHtml(f.field)}" value="${escapeHtml(v.value)}"
            ${f.fixed ? "checked" : ""}> ${escapeHtml(v.value)} <span class="muted">(${v.n})</span></label>`).join(" ")}</fieldset>`).join("")
        : `<p class="muted">${escapeHtml(tr("x_none"))}</p>`;
    } catch (e) { form.querySelector("[data-xfields]").innerHTML = `<p class="bad">${escapeHtml(e.message)}</p>`; }
  };
  document.querySelectorAll("[data-xopen]").forEach(b => b.addEventListener("click", () => open(b.dataset.xopen)));
  if (form.dataset.pick) open(form.dataset.pick);
  form.querySelector("[data-xwhatif]").addEventListener("click", async () => {
    try {
      const w = await api(base + "/whatif", "POST", { rule_id: ruleId, selection: selection() });
      out.innerHTML = `<p>${escapeHtml(tr("x_wi").replace("{d}", w.days).replace("{drop}", w.dropped).replace("{total}", w.total)
        .replace("{high}", w.dropped_high).replace("{kept}", w.kept))}</p>`
        + (w.warnings.length ? `<ul class="warn">${w.warnings.map(x => `<li>${escapeHtml(x)}</li>`).join("")}</ul>` : "");
    } catch (e) { out.innerHTML = `<p class="bad">${escapeHtml(e.message)}</p>`; }
  });
  form.querySelector("[data-xsave]").addEventListener("click", async () => {
    try {
      await api(base + "/new", "POST", { rule_id: ruleId, selection: selection(), name: form.querySelector("[name=xname]").value });
      out.innerHTML = `<p class="good">✓ ${escapeHtml(tr("x_done"))} <a href="${escapeHtml(form.dataset.kpage)}">→</a></p>`;
    } catch (e) { out.innerHTML = `<p class="bad">${escapeHtml(e.message)}</p>`; }
  });
});
