const MONTHS = ["янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"];
const DEMO = new Set(["lic-msk-01.log", "lic-ekb-02.log", "lic-vld-03.log"]);
const STATUS = {
  out: ["Выдана", "st-out"],
  in: ["Возвращена", "st-in"],
  denied: ["Отказ", "st-denied"],
  queued: ["В очереди", "st-queued"],
  interrupted: ["Прервана", "st-stop"],
  unsupported: ["Не найдена", "st-denied"],
  closed: ["Закрыт", "st-in"],
  open: ["Не закрыт", "st-out"],
};
const FEATURE_COLORS = ["#1f7a4d", "#9a5412", "#1d4e89", "#6b3f69", "#3f6b4e", "#8a5a00"];

const state = {
  meta: null,
  picked: null,
  rangeTouched: false,
  titles: {},
  adviceToken: 0,
  refreshToken: 0,
  refreshAbort: null,
  adviceAbort: null,
};

const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function pad(value) {
  return String(value).padStart(2, "0");
}

function parseIso(iso) {
  const match = String(iso || "").match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})/);
  if (!match) return null;
  return { y: +match[1], mo: +match[2], d: +match[3], h: +match[4], mi: +match[5], s: +match[6] };
}

function stamp(iso) {
  const part = parseIso(iso);
  if (!part) return 0;
  return Date.UTC(part.y, part.mo - 1, part.d, part.h, part.mi, part.s);
}

function fmtWhen(iso) {
  const part = parseIso(iso);
  if (!part) return "—";
  return `${part.d} ${MONTHS[part.mo - 1]} ${part.y}, ${pad(part.h)}:${pad(part.mi)}:${pad(part.s)}`;
}

function fmtShort(iso) {
  const part = parseIso(iso);
  if (!part) return "";
  return `${part.d} ${MONTHS[part.mo - 1]}, ${pad(part.h)}:${pad(part.mi)}`;
}

function fmtLocal(iso, offset) {
  const part = parseIso(iso);
  if (!part) return "—";
  const clock = `${part.d} ${MONTHS[part.mo - 1]}, ${pad(part.h)}:${pad(part.mi)}:${pad(part.s)}`;
  return offset ? `${clock} (${offset})` : clock;
}

function isoToInput(iso) {
  const part = parseIso(iso);
  if (!part) return "";
  return `${part.y}-${pad(part.mo)}-${pad(part.d)}T${pad(part.h)}:${pad(part.mi)}`;
}

function inputToIso(value, isEnd) {
  if (!value) return "";
  return `${value}:${isEnd ? "59" : "00"}+03:00`;
}

function formatDuration(seconds, estimated) {
  if (seconds == null) return "—";
  const value = Math.max(0, Math.round(seconds));
  const hours = Math.floor(value / 3600);
  const minutes = Math.floor((value % 3600) / 60);
  let text = `${value} с`;
  if (hours && minutes) text = `${hours} ч ${minutes} мин`;
  else if (hours) text = `${hours} ч`;
  else if (minutes) text = `${minutes} мин`;
  return estimated ? `≈ ${text}` : text;
}

function percent(rate) {
  const value = Math.round(rate * 1000) / 10;
  const text = Number.isInteger(value) ? String(value) : String(value).replace(".", ",");
  return `${text}%`;
}

function pill(kind) {
  const [label, cls] = STATUS[kind] || [kind || "—", "st-in"];
  return `<span class="pill ${cls}">${esc(label)}</span>`;
}

function titleOf(serverId) {
  return state.titles[serverId] || serverId;
}

async function getJson(url, signal) {
  const response = await fetch(url, signal ? { signal } : undefined);
  if (!response.ok) throw new Error(`Ошибка ${response.status}`);
  return response.json();
}

function selectedServers() {
  if (state.picked === null) return "";
  if (state.picked.size === 0) return "-";
  return [...state.picked].join(",");
}

function queryParams(extra) {
  const params = new URLSearchParams();
  const from = inputToIso($("from").value, false);
  const to = inputToIso($("to").value, true);
  if (from) params.set("from", from);
  if (to) params.set("to", to);
  const servers = selectedServers();
  if (servers) params.set("servers", servers);
  if ($("feature").value) params.set("feature", $("feature").value);
  if ($("user").value.trim() && !(extra && extra.exact)) params.set("user", $("user").value.trim());
  if (extra) {
    Object.entries(extra).forEach(([key, value]) => {
      if (value) params.set(key, value);
    });
  }
  return params;
}

function renderMeta() {
  const info = state.meta;
  $("generated").textContent = info.ingested_at ? `Собрано ${fmtWhen(info.ingested_at)} МСК` : "";
  const names = (info.servers || []).map((server) => server.source_file);
  const demo = $("demo");
  if (names.length && names.every((name) => DEMO.has(name))) {
    demo.hidden = false;
    demo.textContent = "Показаны демонстрационные журналы трёх площадок: Москва (UTC+3), Екатеринбург (UTC+5) и Владивосток (UTC+10). Замените файлы в папке log_data на flex.log своих серверов и нажмите «Перечитать журналы».";
  } else {
    demo.hidden = true;
  }
  const warnings = [...new Set(info.warnings || [])];
  const banner = $("warnings");
  banner.hidden = warnings.length === 0;
  banner.textContent = warnings.join(" ");

  state.titles = Object.fromEntries((info.servers || []).map((server) => [server.server_id, server.title]));
  const known = new Set((info.servers || []).map((server) => server.server_id));
  if (state.picked) {
    state.picked = new Set([...state.picked].filter((id) => known.has(id)));
    if (state.picked.size === known.size) state.picked = null;
  }
  $("servers").innerHTML = (info.servers || []).map((server) => {
    const checked = state.picked === null || state.picked.has(server.server_id);
    return `<label class="server">
      <input type="checkbox" data-server="${esc(server.server_id)}" ${checked ? "checked" : ""}>
      <span>
        <strong>${esc(server.title)}</strong>
        <span class="file">${esc(server.source_file)}</span>
        <span class="rel">${esc(server.tz_label || "Пояс не извлечён")}</span>
        <span class="src">${esc(server.offset_label || "смещение неизвестно")} · ${esc(server.msk_relation)}</span>
        <span class="src">Источник: ${esc(server.tz_source_ru)}</span>
      </span>
    </label>`;
  }).join("") || `<p class="empty">В log_data пока нет журналов.</p>`;

  const feature = $("feature");
  const current = feature.value;
  feature.innerHTML = `<option value="">Все фичи</option>` + (info.features || [])
    .map((name) => `<option value="${esc(name)}">${esc(name)}</option>`)
    .join("");
  if ([...feature.options].some((option) => option.value === current)) feature.value = current;
}

function renderKpis(report) {
  const cards = [
    ["Обращения", report.attempts, `выдачи ${report.checkouts} · отказы ${report.denials} · очередь ${report.queued}`],
    ["Выдачи", report.checkouts, `возвратов ${report.checkins}`],
    ["Отказы", report.denials, `${percent(report.denial_rate)} обращений`],
    ["Пользователи", report.users, `${report.hosts} компьютеров`],
    ["Пик лицензий", report.peak_concurrent, report.peak_at ? fmtShort(report.peak_at) : "за период"],
    ["Средний сеанс", formatDuration(report.avg_duration_sec), `прервано ${report.interrupted_sessions}`],
  ];
  $("kpis").innerHTML = cards.map(([label, value, note]) => `
    <article class="kpi">
      <span>${esc(label)}</span>
      <strong>${esc(value ?? "—")}</strong>
      <small>${esc(note)}</small>
    </article>
  `).join("");
}

function axisTicks(min, max, count) {
  if (max <= min) return [min];
  const ticks = [];
  for (let index = 0; index < count; index += 1) {
    ticks.push(min + ((max - min) * index) / (count - 1));
  }
  return ticks;
}

function chartFrame(host, width, height) {
  host.innerHTML = "";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("width", "100%");
  svg.setAttribute("class", "chart");
  svg.setAttribute("role", "img");
  host.appendChild(svg);
  return svg;
}

function addText(svg, x, y, text, anchor) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", "text");
  node.setAttribute("x", x);
  node.setAttribute("y", y);
  if (anchor) node.setAttribute("text-anchor", anchor);
  node.textContent = text;
  svg.appendChild(node);
}

function renderRequests(payload) {
  const host = $("chart-requests");
  const points = payload.points || [];
  if (!points.length) {
    host.innerHTML = `<p class="empty">Нет обращений в выбранном периоде.</p>`;
    return;
  }
  const width = 680;
  const height = 240;
  const left = 32;
  const right = 12;
  const top = 12;
  const bottom = 28;
  const max = Math.max(1, ...points.map((point) => point.out + point.denied + point.queued));
  const svg = chartFrame(host, width, height);
  const slot = (width - left - right) / points.length;
  const y = (value) => top + (height - top - bottom) * (1 - value / max);
  addText(svg, 4, y(max) + 4, String(max));
  addText(svg, 4, y(0), "0");
  points.forEach((point, index) => {
    const x = left + index * slot + 1;
    const bar = Math.max(0, slot - 2);
    const hDenied = y(0) - y(point.denied);
    const hOut = y(0) - y(point.out);
    const hQueue = y(0) - y(point.queued);
    let cursor = y(0);
    [["#9f2d22", hDenied], ["#1f7a4d", hOut], ["#c48a12", hQueue]].forEach(([color, barHeight]) => {
      if (barHeight <= 0) return;
      cursor -= barHeight;
      const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      rect.setAttribute("x", x);
      rect.setAttribute("y", cursor);
      rect.setAttribute("width", bar);
      rect.setAttribute("height", barHeight);
      rect.setAttribute("fill", color);
      const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
      title.textContent = `${fmtShort(point.t)}: выдачи ${point.out}, отказы ${point.denied}, очередь ${point.queued}`;
      rect.appendChild(title);
      svg.appendChild(rect);
    });
  });
  const labelStep = Math.ceil(points.length / 6);
  points.forEach((point, index) => {
    if (index % labelStep !== 0 && index !== points.length - 1) return;
    const end = index === points.length - 1;
    addText(svg, left + index * slot + (end ? Math.max(0, slot - 2) : 0), height - 8, fmtShort(point.t), end ? "end" : undefined);
  });
  host.insertAdjacentHTML("beforeend", `<div class="legend">
    <span><i class="swatch" style="background:#1f7a4d"></i>выдача</span>
    <span><i class="swatch" style="background:#9f2d22"></i>отказ</span>
    <span><i class="swatch" style="background:#c48a12"></i>очередь</span>
  </div>`);
}

function renderConcurrency(payload) {
  const host = $("chart-concurrent");
  const points = payload.points || [];
  if (!points.length) {
    host.innerHTML = `<p class="empty">Нет выдач в выбранном периоде.</p>`;
    return;
  }
  const width = 560;
  const height = 240;
  const left = 28;
  const right = 8;
  const top = 12;
  const bottom = 28;
  const min = stamp(points[0].t);
  const max = stamp(points[points.length - 1].t);
  const peak = Math.max(1, payload.peak || 0, ...points.map((point) => point.total));
  const svg = chartFrame(host, width, height);
  svg.setAttribute("aria-label", `Пик ${payload.peak} одновременных лицензий`);
  const x = (iso) => {
    if (max === min) return left;
    return left + ((stamp(iso) - min) / (max - min)) * (width - left - right);
  };
  const y = (value) => top + (height - top - bottom) * (1 - value / peak);
  addText(svg, 2, y(peak) + 4, String(peak));
  addText(svg, 2, y(0), "0");
  let path = "";
  points.forEach((point, index) => {
    const px = x(point.t);
    const py = y(point.total);
    if (index === 0) path += `M ${px} ${py}`;
    else path += ` L ${px} ${y(points[index - 1].total)} L ${px} ${py}`;
  });
  const area = document.createElementNS("http://www.w3.org/2000/svg", "path");
  area.setAttribute("d", `${path} L ${x(points[points.length - 1].t)} ${y(0)} L ${x(points[0].t)} ${y(0)} Z`);
  area.setAttribute("fill", "rgba(22, 52, 58, 0.12)");
  svg.appendChild(area);
  const line = document.createElementNS("http://www.w3.org/2000/svg", "path");
  line.setAttribute("d", path);
  line.setAttribute("fill", "none");
  line.setAttribute("stroke", "#16343a");
  line.setAttribute("stroke-width", "2");
  svg.appendChild(line);
  (payload.features || []).filter((name) => name !== "прочие").forEach((name, index) => {
    let featurePath = "";
    points.forEach((point, pointIndex) => {
      const px = x(point.t);
      const py = y(point.features?.[name] || 0);
      if (pointIndex === 0) featurePath += `M ${px} ${py}`;
      else featurePath += ` L ${px} ${y(points[pointIndex - 1].features?.[name] || 0)} L ${px} ${py}`;
    });
    const featureLine = document.createElementNS("http://www.w3.org/2000/svg", "path");
    featureLine.setAttribute("d", featurePath);
    featureLine.setAttribute("fill", "none");
    featureLine.setAttribute("stroke", FEATURE_COLORS[index % FEATURE_COLORS.length]);
    featureLine.setAttribute("stroke-width", "1.4");
    svg.appendChild(featureLine);
  });
  axisTicks(min, max, 5).forEach((value) => {
    const probe = new Date(value);
    const iso = `${probe.getUTCFullYear()}-${pad(probe.getUTCMonth() + 1)}-${pad(probe.getUTCDate())}T${pad(probe.getUTCHours())}:${pad(probe.getUTCMinutes())}:00+03:00`;
    const px = x(iso);
    const anchor = px > width - 96 ? "end" : px < 96 ? "start" : "middle";
    addText(svg, px, height - 8, fmtShort(iso), anchor);
  });
  const legend = [`<span><i class="swatch" style="background:#16343a"></i>всего, пик ${esc(payload.peak)}${payload.peak_at ? ` · ${esc(fmtShort(payload.peak_at))}` : ""}</span>`]
    .concat((payload.features || []).filter((name) => name !== "прочие").map((name, index) =>
      `<span><i class="swatch" style="background:${FEATURE_COLORS[index % FEATURE_COLORS.length]}"></i>${esc(name)}</span>`));
  host.insertAdjacentHTML("beforeend", `<div class="legend">${legend.join("")}</div>`);
}

function table(headers, rows) {
  if (!rows.length) return `<p class="empty">Нет данных в выбранном периоде.</p>`;
  const head = headers.map((item) => `<th>${esc(item)}</th>`).join("");
  const body = rows.map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join("")}</tr>`).join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function renderUsers(payload) {
  const rows = (payload.users || []).map((user) => [
    `<button type="button" class="link" data-user="${esc(user.username)}">${esc(user.username)}</button>`,
    pill(user.last_status),
    esc(user.servers.map(titleOf).join(", ")),
    esc(user.features.join(", ")),
    esc(user.checkouts),
    esc(user.denials),
    esc(formatDuration(user.hold_sec, user.hold_estimated)),
    esc(fmtWhen(user.last_msk)),
  ]);
  $("users").innerHTML = table(
    ["Пользователь", "Последнее обращение", "Серверы", "Фичи", "Выдачи", "Отказы", "Удержание", "Время МСК"],
    rows,
  );
}

function renderDenials(payload) {
  const rows = (payload.denials || []).map((item) => [
    esc(fmtWhen(item.ts_msk)),
    esc(fmtLocal(item.ts_local, item.offset_label)),
    esc(titleOf(item.server_id)),
    `<button type="button" class="link" data-user="${esc(item.username)}">${esc(item.username)}</button>`,
    esc(item.client_host),
    esc(item.feature),
    `${esc(item.reason_ru || item.reason || "—")}${item.reason && item.reason_ru ? `<span class="sub">${esc(item.reason)}</span>` : ""}`,
  ]);
  const note = payload.truncated ? `<p class="quiet">Показаны первые ${rows.length} из ${payload.total}.</p>` : "";
  $("denials").innerHTML = note + table(
    ["Время МСК", "Локальное время сервера", "Сервер", "Пользователь", "Компьютер", "Фича", "Причина"],
    rows,
  );
}

function renderSessions(payload) {
  const rows = (payload.sessions || []).map((item) => [
    esc(fmtWhen(item.start_msk)),
    item.status === "open" ? "не закрыт в журнале" : esc(fmtWhen(item.end_msk)),
    esc(formatDuration(item.duration_sec, item.status === "open")),
    `<button type="button" class="link" data-user="${esc(item.username)}">${esc(item.username)}</button>`,
    esc(item.client_host),
    esc(item.count > 1 ? `${item.feature} ×${item.count}` : item.feature),
    esc(titleOf(item.server_id)),
    pill(item.status),
  ]);
  const note = payload.truncated ? `<p class="quiet">Показаны первые ${rows.length} из ${payload.total}.</p>` : "";
  $("sessions").innerHTML = note + table(
    ["Начало МСК", "Конец МСК", "Длительность", "Пользователь", "Компьютер", "Фича", "Сервер", "Статус"],
    rows,
  );
}

async function refresh() {
  const token = ++state.refreshToken;
  if (state.refreshAbort) state.refreshAbort.abort();
  if (state.adviceAbort) state.adviceAbort.abort();
  state.refreshAbort = new AbortController();
  const signal = state.refreshAbort.signal;
  const params = queryParams();
  $("export").href = `/api/export.csv?${params.toString()}`;
  const query = params.toString();
  const suffix = query ? `?${query}` : "";
  try {
    const [report, time, conc, people, refused, sessions, seats] = await Promise.all([
      getJson(`/api/summary${suffix}`, signal),
      getJson(`/api/timeline${suffix}`, signal),
      getJson(`/api/concurrency${suffix}`, signal),
      getJson(`/api/users${suffix}`, signal),
      getJson(`/api/denials${suffix}`, signal),
      getJson(`/api/sessions${suffix}`, signal),
      getJson(`/api/capacity${suffix}`, signal),
    ]);
    if (token !== state.refreshToken) return;
    renderKpis(report);
    renderRequests(time);
    renderConcurrency(conc);
    renderUsers(people);
    renderDenials(refused);
    renderSessions(sessions);
    renderCapacity(seats);
    state.adviceToken += 1;
    $("advice").hidden = true;
    $("advice").innerHTML = "";
    $("advise").disabled = false;
  } catch (error) {
    if (error.name === "AbortError" || token !== state.refreshToken) return;
    throw error;
  }
}

function renderCapacity(facts) {
  const host = $("capacity");
  const features = facts.features || [];
  if (!features.length) {
    host.innerHTML = `<p class="empty">В выбранном периоде нет обращений.</p>`;
    return;
  }
  const scope = facts.scope === "personal"
    ? "Персональные отказы показаны отдельно; занятость и рекомендация о закупке — по общему пулу."
    : "Показатели занятости и достаточности относятся к общему пулу сервера и фичи.";
  const lead = `Реальных отказов из-за нехватки: ${facts.real_denials}. По списку доступа: ${facts.access_denials}. Добавить лицензий: ${facts.add_total}. ${scope}`;
  const rows = features.map((item) => [
    esc(item.server),
    esc(item.feature),
    esc(item.peak),
    esc(item.inferred_pool ?? "—"),
    esc(item.capacity_denials),
    esc(item.access_denials),
    item.extra ? `<strong>${esc(item.extra)}</strong>` : "0",
    esc(item.note),
  ]);
  const release = facts.release || {};
  const holders = (release.holders || []).slice(0, 5).map((item) => [
    esc(item.username),
    esc(item.hold),
    esc(item.max_hold),
    esc((item.longest && item.longest.feature) || ""),
    esc(item.closed),
    esc(item.interrupted),
  ]);
  host.innerHTML = `<p>${esc(lead)}</p>`
    + `<div class="table-wrap">${table(
      ["Сервер", "Фича", "Пик", "Занято при отказе", "Нехватка", "Доступ", "Добавить", "Вывод"],
      rows,
    )}</div>`
    + `<h3>Высвобождение</h3><p>${esc(release.summary || "")}</p>`
    + (holders.length
      ? `<div class="table-wrap">${table(
        ["Пользователь", "Всего держал", "Самый долгий", "Фича", "Вернул", "Прерван"],
        holders,
      )}</div>`
      : "");
}

function adviceBlock(title, body) {
  if (!body) return "";
  return `<h3>${esc(title)}</h3><p>${esc(body)}</p>`;
}

function renderAdvice(payload) {
  const box = $("advice");
  box.hidden = false;
  const llm = payload.llm || {};
  if (!llm.ok) {
    box.innerHTML = `<p class="banner">${esc(llm.error || "Ollama не ответила.")}</p>`;
    return;
  }
  const text = llm.text || {};
  const recs = (text.recommendations || []).filter((item) => item && (item.text || item.add));
  const recHtml = recs.length
    ? `<ul>${recs.map((item) => `<li><strong>${esc(item.server)} · ${esc(item.feature)}: +${esc(item.add ?? 0)}</strong> ${esc(item.text || "")}</li>`).join("")}</ul>`
    : "";
  box.innerHTML = `<p class="quiet">Модель ${esc(llm.model)}</p>`
    + adviceBlock("Оценка", text.summary)
    + adviceBlock("Реальные отказы", text.real_denials)
    + adviceBlock("Достаточность", text.sufficiency)
    + (recs.length ? `<h3>Сколько добавить</h3>${recHtml}` : "")
    + adviceBlock("Высвобождение", text.release)
    + adviceBlock("Не повод покупать", text.not_a_reason_to_buy);
}

async function openUser(username) {
  const params = queryParams({ exact: username });
  const payload = await getJson(`/api/events?${params.toString()}`);
  $("drawer-title").textContent = username;
  const rows = (payload.events || []).map((item) => [
    esc(fmtWhen(item.ts_msk)),
    esc(fmtLocal(item.ts_local, item.offset_label)),
    esc(titleOf(item.server_id)),
    pill(item.kind),
    esc(item.feature),
    esc(item.client_host),
    esc(item.reason_ru || item.reason || ""),
  ]);
  const shown = payload.truncated
    ? `<p class="quiet">Показаны первые ${rows.length} из ${payload.total} обращений.</p>`
    : "";
  $("drawer-body").innerHTML = `<p class="quiet">Время обращений сведено к Москве. Рядом оставлено локальное время сервера, на котором зафиксировано событие.</p>`
    + shown
    + table(["Время МСК", "Локальное", "Сервер", "Событие", "Фича", "Компьютер", "Комментарий"], rows);
  $("drawer").hidden = false;
}

function closeDrawer() {
  $("drawer").hidden = true;
}

async function loadLlmStatus() {
  const node = $("llm-status");
  try {
    const info = await getJson("/api/llm");
    node.textContent = info.ok ? `Ollama: ${info.model}` : info.error;
  } catch (error) {
    node.textContent = "Не удалось проверить Ollama.";
  }
}

async function boot() {
  $("reload").disabled = true;
  state.meta = await getJson("/api/meta");
  renderMeta();
  loadLlmStatus();
  while (state.meta.loading) {
    await new Promise((resolve) => setTimeout(resolve, 4000));
    state.meta = await getJson("/api/meta");
    renderMeta();
  }
  if (!state.rangeTouched && state.meta.range) {
    $("from").value = isoToInput(state.meta.range.from);
    $("to").value = isoToInput(state.meta.range.to);
  }
  $("reload").disabled = false;
  await refresh();
}

$("servers").addEventListener("change", (event) => {
  const input = event.target.closest("input[data-server]");
  if (!input) return;
  const ids = (state.meta.servers || []).map((server) => server.server_id);
  if (state.picked === null) state.picked = new Set(ids);
  if (input.checked) state.picked.add(input.dataset.server);
  else state.picked.delete(input.dataset.server);
  if (state.picked.size === ids.length) state.picked = null;
  refresh().catch(showError);
});

$("all-servers").addEventListener("click", () => {
  state.picked = null;
  renderMeta();
  refresh().catch(showError);
});

["from", "to", "feature"].forEach((id) => {
  $(id).addEventListener("change", () => {
    if (id === "from" || id === "to") state.rangeTouched = true;
    refresh().catch(showError);
  });
});

let userTimer = 0;
$("user").addEventListener("input", () => {
  clearTimeout(userTimer);
  userTimer = setTimeout(() => refresh().catch(showError), 250);
});

document.body.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-user]");
  if (!button) return;
  openUser(button.dataset.user).catch(showError);
});

$("drawer").addEventListener("click", (event) => {
  if (event.target === $("drawer")) closeDrawer();
});
$("drawer-close").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeDrawer();
});

$("advise").addEventListener("click", async () => {
  const button = $("advise");
  const token = ++state.adviceToken;
  if (state.adviceAbort) state.adviceAbort.abort();
  state.adviceAbort = new AbortController();
  button.disabled = true;
  $("advice").hidden = false;
  $("advice").innerHTML = `<p class="quiet">Модель читает сводку отказов, пик занятости и возвраты лицензий…</p>`;
  try {
    const payload = await getJson(`/api/advice?${queryParams().toString()}`, state.adviceAbort.signal);
    if (token !== state.adviceToken) return;
    if (payload.facts) renderCapacity(payload.facts);
    renderAdvice(payload);
  } catch (error) {
    if (error.name === "AbortError" || token !== state.adviceToken) return;
    $("advice").innerHTML = `<p class="banner">${esc(error.message || "Не удалось получить оценку.")}</p>`;
  } finally {
    if (token === state.adviceToken) button.disabled = false;
  }
});

$("reload").addEventListener("click", async () => {
  $("reload").disabled = true;
  try {
    await fetch("/api/reload", { method: "POST" });
    await boot();
  } catch (error) {
    showError(error);
  } finally {
    $("reload").disabled = false;
  }
});

function showError(error) {
  const banner = $("warnings");
  banner.hidden = false;
  banner.textContent = error.message || "Не удалось обновить сводку.";
}

boot().catch(showError);
