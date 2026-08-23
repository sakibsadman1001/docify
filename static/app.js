const state = {
  currentUser: null,
  users: [],
  selectedMessageId: null,
};

const el = (id) => document.getElementById(id);

if (window.pdfjsLib) {
  pdfjsLib.GlobalWorkerOptions.workerSrc = "vendor/pdf.worker.min.js";
}

// Nav
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
    btn.classList.add("active");
    el(`view-${btn.dataset.view}`).classList.remove("hidden");
    if (btn.dataset.view === "inbox") loadInbox();
    if (btn.dataset.view === "chain") loadChainDropdown();
  });
});

// Users
async function loadUsers() {
  const res = await fetch("/api/users");
  state.users = await res.json();

  const userSelect = el("userSelect");
  userSelect.innerHTML = "";
  state.users.forEach((u) => {
    const opt = document.createElement("option");
    opt.value = u.username;
    opt.textContent = u.username;
    userSelect.appendChild(opt);
  });

  state.currentUser = state.users[0]?.username || null;
  userSelect.value = state.currentUser;
  updateUserKeyDisplay();
  populateReceiverSelect();

  userSelect.addEventListener("change", () => {
    state.currentUser = userSelect.value;
    updateUserKeyDisplay();
    populateReceiverSelect();
    loadInbox();
  });
}

function updateUserKeyDisplay() {
  const u = state.users.find((x) => x.username === state.currentUser);
  el("userKeyDisplay").textContent = u ? `pub ${u.public_key.slice(0, 24)}…` : "";
}

function populateReceiverSelect() {
  const sel = el("receiverSelect");
  sel.innerHTML = "";
  state.users
    .filter((u) => u.username !== state.currentUser)
    .forEach((u) => {
      const opt = document.createElement("option");
      opt.value = u.username;
      opt.textContent = u.username;
      sel.appendChild(opt);
    });
}

// Sending
el("sendForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = el("sendFile");
  if (!fileInput.files.length) return;

  const fd = new FormData();
  fd.append("sender", state.currentUser);
  fd.append("receiver", el("receiverSelect").value);
  fd.append("file", fileInput.files[0]);

  const res = await fetch("/api/send", { method: "POST", body: fd });
  if (!res.ok) {
    alert("Send failed: " + (await res.text()));
    return;
  }
  const data = await res.json();

  el("sr-id").textContent = data.id;
  el("sr-root").textContent = data.root_hash;
  el("sr-chunks").textContent = data.chunk_count;
  el("sr-size").textContent = `${data.file_size.toLocaleString()} bytes`;
  el("sendResult").classList.remove("hidden");
  fileInput.value = "";
});

// Inbox
async function loadInbox() {
  const res = await fetch(`/api/inbox/${state.currentUser}`);
  const messages = await res.json();

  const list = el("inboxList");
  list.innerHTML = "";

  if (messages.length === 0) {
    list.innerHTML = '<p class="empty-state">No messages yet.</p>';
    el("messageDetail").classList.add("hidden");
    return;
  }

  messages.forEach((m) => {
    const item = document.createElement("div");
    item.className = "inbox-item";
    item.innerHTML = `<div class="from">from ${m.sender}</div><div class="fname">${m.filename}</div>`;
    item.addEventListener("click", () => selectMessage(m.id, item));
    list.appendChild(item);
  });
}

async function selectMessage(id, itemEl) {
  document.querySelectorAll(".inbox-item").forEach((i) => i.classList.remove("active"));
  if (itemEl) itemEl.classList.add("active");

  state.selectedMessageId = id;
  const res = await fetch(`/api/message/${id}`);
  const m = await res.json();

  el("md-filename").textContent = m.filename;
  el("md-sender").textContent = m.sender;
  el("md-root").textContent = m.root_hash;
  el("md-chunks").textContent = m.chunk_count;
  el("md-size").textContent = `${m.file_size.toLocaleString()} bytes`;

  el("verifyResult").classList.add("hidden");
  el("verifyResult").innerHTML = "";
  el("verifyFile").value = "";
  el("pdfPreviewSection").classList.add("hidden");
  el("pdfPreviewGrid").innerHTML = "";
  el("messageDetail").classList.remove("hidden");
}

el("downloadOriginalBtn").addEventListener("click", () => {
  if (!state.selectedMessageId) return;
  window.open(`/api/download/original/${state.selectedMessageId}`, "_blank");
});

el("tamperDemoBtn").addEventListener("click", async () => {
  if (!state.selectedMessageId) return;
  const res = await fetch(`/api/demo/tamper/${state.selectedMessageId}`, { method: "POST" });
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `tampered_${state.selectedMessageId}.pdf`;
  a.click();
  URL.revokeObjectURL(url);
});

el("verifyBtn").addEventListener("click", async () => {
  if (!state.selectedMessageId) return;
  const fileInput = el("verifyFile");
  if (!fileInput.files.length) {
    alert("Choose a file to verify first.");
    return;
  }
  const verifiedFile = fileInput.files[0];

  const fd = new FormData();
  fd.append("file", verifiedFile);

  const res = await fetch(`/api/verify/${state.selectedMessageId}`, { method: "POST", body: fd });
  const result = await res.json();
  renderVerifyResult(result);
  renderPdfPreview(verifiedFile, result);
});

function renderVerifyResult(r) {
  const container = el("verifyResult");
  container.classList.remove("hidden");

  const sigPill = `<span class="status-pill ${r.signature_ok ? "ok" : "bad"}"><span class="dot"></span>Signature ${r.signature_ok ? "valid - authentic sender" : "INVALID"}</span>`;
  const intPill = `<span class="status-pill ${r.integrity_ok ? "ok" : "bad"}"><span class="dot"></span>Integrity ${r.integrity_ok ? "match - unmodified" : "MISMATCH - tampered"}</span>`;

  let html = `<div class="status-row">${sigPill}${intPill}</div>`;

  // Bucketed chunk-strip visualization: group chunks into at most ~140
  const totalChunks = Math.max(r.original_chunk_count, r.received_chunk_count);
  const bucketCount = Math.min(140, totalChunks);
  const chunksPerBucket = Math.ceil(totalChunks / bucketCount);
  const mismatchSet = new Set(r.mismatched_chunks);

  let blocks = "";
  for (let b = 0; b < bucketCount; b++) {
    const startChunk = b * chunksPerBucket;
    const endChunk = Math.min(startChunk + chunksPerBucket, totalChunks);
    let bad = false;
    for (let c = startChunk; c < endChunk; c++) {
      if (mismatchSet.has(c)) { bad = true; break; }
    }
    blocks += `<div class="chunk-block ${bad ? "bad" : ""}"></div>`;
  }

  html += `<div class="chunk-strip-label"><span>Byte 0</span><span>Document map (${totalChunks} chunks × ${r.chunk_size} B)</span><span>Byte ${r.original_file_size.toLocaleString()}</span></div>`;
  html += `<div class="chunk-strip">${blocks}</div>`;

  if (!r.integrity_ok) {
    html += `<table class="mismatch-table"><thead><tr><th>Chunk #</th><th>Byte range</th></tr></thead><tbody>`;
    const shown = r.mismatched_chunks.slice(0, 25);
    shown.forEach((idx, i) => {
      const range = r.byte_ranges[i];
      html += `<tr><td>${idx}</td><td>${range[0].toLocaleString()} – ${range[1].toLocaleString()}</td></tr>`;
    });
    html += `</tbody></table>`;
    if (r.mismatched_chunks.length > shown.length) {
      html += `<p style="color:var(--muted);font-size:12.5px;margin-top:8px;">+ ${r.mismatched_chunks.length - shown.length} more mismatched chunk(s)</p>`;
    }
    if (r.length_changed) {
      html += `<p style="color:var(--danger);font-size:13px;margin-top:10px;">Document length changed: ${r.extra.kind} content from chunk ${r.extra.from_chunk} to ${r.extra.to_chunk}.</p>`;
    }
  }

  container.innerHTML = html;
}

// PDF Preview
async function renderPdfPreview(file, result) {
  const section = el("pdfPreviewSection");
  const grid = el("pdfPreviewGrid");
  grid.innerHTML = "";

  if (!window.pdfjsLib) {
    section.classList.add("hidden");
    return;
  }

  let pdfDoc;
  try {
    const buf = await file.arrayBuffer();
    pdfDoc = await pdfjsLib.getDocument({ data: buf }).promise;
  } catch (err) {
    section.classList.add("hidden");
    return;
  }

  section.classList.remove("hidden");
  const flaggedPages = new Set();
  if (!result.integrity_ok && result.original_file_size > 0) {
    result.byte_ranges.forEach(([start, end]) => {
      const midpoint = (start + end) / 2;
      const fraction = midpoint / result.original_file_size;
      const estimatedPage = Math.min(
        pdfDoc.numPages,
        Math.max(1, Math.ceil(fraction * pdfDoc.numPages))
      );
      flaggedPages.add(estimatedPage);
    });
  }

  const MAX_RENDERED_PAGES = 40;
  const pageCount = Math.min(pdfDoc.numPages, MAX_RENDERED_PAGES);

  for (let pageNum = 1; pageNum <= pageCount; pageNum++) {
    const page = await pdfDoc.getPage(pageNum);
    const baseViewport = page.getViewport({ scale: 1 });
    const renderWidth = 480;
    const scale = renderWidth / baseViewport.width;
    const viewport = page.getViewport({ scale });

    const canvas = document.createElement("canvas");
    canvas.width = viewport.width;
    canvas.height = viewport.height;
    const ctx = canvas.getContext("2d");
    await page.render({ canvasContext: ctx, viewport }).promise;

    const card = document.createElement("div");
    card.className = "pdf-page-card" + (flaggedPages.has(pageNum) ? " flagged" : "");
    card.appendChild(canvas);
    const label = document.createElement("div");
    label.className = "page-num";
    label.textContent = `Page ${pageNum}`;
    card.appendChild(label);
    grid.appendChild(card);
  }

  if (pdfDoc.numPages > MAX_RENDERED_PAGES) {
    const note = document.createElement("p");
    note.className = "pdf-preview-note";
    note.textContent = `Showing first ${MAX_RENDERED_PAGES} of ${pdfDoc.numPages} pages.`;
    grid.parentElement.appendChild(note);
  }
}

// Chain Audit
el("verifyChainBtn").addEventListener("click", async () => {
  const res = await fetch("/api/chain/verify");
  const data = await res.json();
  renderChain(data);
});

function renderChain(data) {
  const statusEl = el("chainStatus");
  statusEl.innerHTML = data.chain_intact
    ? `<span class="status-pill ok"><span class="dot"></span>Chain intact - no record has been altered</span>`
    : `<span class="status-pill bad"><span class="dot"></span>Chain broken starting at record #${data.broken_from_id}</span>`;

  const tbody = document.querySelector("#chainTable tbody");
  tbody.innerHTML = "";
  data.records.forEach((r) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${r.id}</td>
      <td>${r.sender}</td>
      <td>${r.receiver}</td>
      <td>${r.filename}</td>
      <td class="${r.ok ? "link-ok" : "link-bad"}">${r.ok ? "OK" : "BROKEN"}</td>
    `;
    tbody.appendChild(tr);
  });
}

async function loadChainDropdown() {
  const res = await fetch("/api/messages/all");
  const messages = await res.json();
  const sel = el("corruptMsgSelect");
  sel.innerHTML = "";
  messages.forEach((m) => {
    const opt = document.createElement("option");
    opt.value = m.id;
    opt.textContent = `#${m.id} · ${m.sender} → ${m.receiver} · ${m.filename}`;
    sel.appendChild(opt);
  });
}

el("corruptBtn").addEventListener("click", async () => {
  const id = el("corruptMsgSelect").value;
  if (!id) return;
  await fetch(`/api/demo/corrupt-chain/${id}`, { method: "POST" });
  const res = await fetch("/api/chain/verify");
  const data = await res.json();
  renderChain(data);
});

loadUsers();