"use strict";

const $ = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 2 });
const rate = new Intl.NumberFormat("ru-RU", { style: "percent", maximumFractionDigits: 1 });
const weekdays = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"];
const state = {
  meta: null, report: null, denials: null, lifecycle: null, pools: null,
  request: null, serverNames: {}, exactUser: null, ready: false, period: "month",
  tab: "overview", llmJob: null, llmPoll: null, llmLatest: null, userSort: { key: "attempts", dir: "desc" },
  rankOffset: 0, eventOffset: 0, heatWeekday: null, heatHour: null,
};

function el(tag, className = "", content = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content !== "") node.textContent = content;
  return node;
}
function format(value) { return number.format(value ?? 0); }
function dateLabel(day) { return day ? String(day).slice(0, 10).split("-").reverse().join(".") : "—"; }
function duration(seconds) {
  if (seconds == null) return "—";
  if (seconds < 60) return format(seconds) + " с";
  if (seconds < 3600) return format(seconds / 60) + " мин";
  return format(seconds / 3600) + " ч";
}
function empty(target, message = "Нет данных за выбранный период.") {
  target.replaceChildren(el("p", "empty", message));
}
async function requestJson(url, signal, options) {
  const response = await fetch(url, { signal, ...(options || {}) });
  if (!response.ok) throw new Error("Ошибка загрузки (" + response.status + ")");
  return response.json();
}
function fillSelect(id, items) {
  const select = $(id);
  for (const [value, label] of items) {
    const option = el("option", "", label);
    option.value = value;
    select.append(option);
  }
}
function params() {
  const query = new URLSearchParams();
  if (state.period && state.period !== "custom") query.set("period", state.period);
  if ($("from").value) query.set("from", $("from").value);
  if ($("to").value) query.set("to", $("to").value);
  if ($("server").value) query.set("servers", $("server").value);
  if ($("feature").value) query.set("feature", $("feature").value);
  if ($("denial-class").value) query.set("denial_class", $("denial-class").value);
  if (state.exactUser) query.set("exact", state.exactUser);
  else if ($("user").value.trim()) query.set("user", $("user").value.trim());
  return query;
}
function persist() {
  const query = params();
  query.set("tab", state.tab);
  history.replaceState(null, "", "/analytics?" + query.toString());
}
function restore() {
  const query = new URLSearchParams(location.search);
  state.period = query.get("period") || "month";
  state.tab = query.get("tab") || "overview";
  if (query.get("from")) $("from").value = query.get("from").slice(0, 10);
  if (query.get("to")) $("to").value = query.get("to").slice(0, 10);
  if (query.get("servers")) $("server").value = query.get("servers");
  if (query.get("feature")) $("feature").value = query.get("feature");
  if (query.get("user")) $("user").value = query.get("user");
  if (query.get("exact")) { state.exactUser = query.get("exact"); $("user").value = query.get("exact"); }
  if (query.get("denial_class")) $("denial-class").value = query.get("denial_class");
  if (!query.get("period") && (query.get("from") || query.get("to"))) state.period = "custom";
}
function markPeriod(period) {
  document.querySelectorAll("[data-period]").forEach((button) => {
    const active = button.dataset.period === period;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
}
function metric(label, value, note, danger = false) {
  const card = el("article", "metric");
  card.append(el("p", "metric-label", label), el("p", "metric-value" + (danger ? " danger" : ""), value), el("p", "metric-note", note));
  return card;
}
function renderMetrics(report) {
  const t = report.totals;
  const s = report.sessions || {};
  $("metrics").replaceChildren(
    metric("Обращения", format(t.attempts), "Выдачи, отказы и очередь"),
    metric("Успешные выдачи", format(t.checkouts), "События OUT"),
    metric("Выдано лицензий", format(t.issued), "Сумма количества по OUT"),
    metric("Отказы", format(t.denials), rate.format(t.denial_rate || 0) + " обращений · очередь " + format(t.queued), t.denials > 0),
    metric("Возвраты", format(t.checkins), "События IN, отдельно от сеансов"),
    metric("Сеансы", format(t.sessions), "Закрыто " + format(s.closed) + " · открыто " + format(s.open) + " · прервано " + format(s.interrupted)),
    metric("Пользователи", format(t.users), "Серверов: " + format(t.active_servers) + " · фич: " + format(t.features)),
    metric("Лицензие-часы", format(s.license_hours), "Наблюдаемая занятость периода"),
    metric("Пик занятости", format(t.peak_concurrent), t.peak_at ? "В " + t.peak_at : "Наблюдаемый максимум, не размер пула"),
    metric("Неподдерживаемые", format(t.unsupported), "События UNSUPPORTED")
  );
}
function renderComparison(report) {
  const target = $("comparison");
  const comparison = report.comparison;
  if (!comparison || !comparison.available) {
    $("compare-caption").textContent = (comparison && comparison.notes && comparison.notes[0]) || "Предыдущий период недоступен.";
    return empty(target, $("compare-caption").textContent);
  }
  if (comparison.mode === "long_term") {
    $("compare-caption").textContent = (comparison.notes || ["Долгосрочные изменения по месяцам и кварталам."]).join(" ");
    const months = el("div", "table-scroll");
    const quarters = el("div", "table-scroll");
    tableFrom(months, comparison.months || [], [
      { label: "Месяц", value: (row) => row.month },
      { label: "Покрытие", value: (row) => row.coverage || "—" },
      { label: "Обращения", value: (row) => format(row.attempts) },
      { label: "Выдачи", value: (row) => format(row.checkouts) },
      { label: "Отказы", value: (row) => format(row.denials) },
      { label: "Возвраты", value: (row) => format(row.checkins) },
      { label: "Доля отказов", value: (row) => rate.format(row.denial_rate || 0) },
    ]);
    tableFrom(quarters, comparison.quarters || [], [
      { label: "Квартал", value: (row) => row.quarter },
      { label: "Покрытие", value: (row) => row.coverage || "—" },
      { label: "Обращения", value: (row) => format(row.attempts) },
      { label: "Выдачи", value: (row) => format(row.checkouts) },
      { label: "Отказы", value: (row) => format(row.denials) },
      { label: "Возвраты", value: (row) => format(row.checkins) },
      { label: "Доля отказов", value: (row) => rate.format(row.denial_rate || 0) },
    ]);
    target.replaceChildren(el("h3", "", "По месяцам"), months, el("h3", "", "По кварталам"), quarters);
    return;
  }
  const previous = comparison.period || {};
  $("compare-caption").textContent = comparison.complete
    ? ((comparison.notes || []).join(" ") || "Сопоставление с предыдущими днями той же длины.")
    : (comparison.limitation || (comparison.notes || []).join(" ") || "Предыдущий период покрыт журналами не полностью.");
  const labels = {
    attempts: "Обращения", checkouts: "Выдачи", denials: "Отказы", checkins: "Возвраты",
    issued: "Выдано лицензий", unsupported: "UNSUPPORTED", denial_rate: "Доля отказов",
  };
  const rows = Object.entries(comparison.metrics || {}).map(([key, row]) => ({ key, ...row }));
  tableFrom(target, rows, [
    { label: "Показатель", value: (row) => labels[row.key] || row.key },
    { label: "Текущий период", value: (row) => row.key === "denial_rate" ? rate.format(row.current || 0) : format(row.current) },
    { label: "Предыдущий " + (previous.from_day || "") + " — " + (previous.to_day || ""), value: (row) => row.key === "denial_rate" ? rate.format(row.previous || 0) : format(row.previous) },
    { label: "Изменение", value: (row) => row.ratio == null ? "—" : rate.format(row.ratio) },
  ]);
  if (!comparison.complete) {
    target.append(el("p", "quiet", comparison.limitation || "Предыдущий период покрыт журналами не полностью."));
  }
}
function renderTrend(report) {
  const target = $("trend");
  const granularity = { month: "месяцам", week: "неделям", day: "дням", hour: "часам" }[report.granularity] || "интервалам";
  $("trend-caption").textContent = "Обращения по " + granularity + " · МСК";
  if (!report.trend.length) return empty(target);
  const data = report.trend;
  const maximum = Math.max(1, ...data.map((row) => row.attempts));
  const layout = el("div", "chart-layout");
  const axis = el("div", "chart-axis");
  [maximum, Math.round(maximum * 2 / 3), Math.round(maximum / 3), 0].forEach((value) => axis.append(el("span", "", format(value))));
  const scroller = el("div", "chart-scroll");
  const chart = el("div", "chart-bars");
  const labels = el("div", "chart-labels");
  [chart, labels].forEach((node) => node.style.setProperty("--columns", data.length));
  const step = Math.max(1, Math.ceil(data.length / 7));
  data.forEach((row, index) => {
    const column = el("div", "chart-column");
    const description = dateLabel(row.day) + " · Выдачи: " + format(row.checkouts) + " · Отказы: " + format(row.denials) + " · Возвраты: " + format(row.checkins) + " · Доля отказов: " + rate.format(row.denial_rate || 0);
    column.title = description;
    column.tabIndex = row.attempts ? 0 : -1;
    const stack = el("div", "chart-stack");
    if (row.attempts) {
      stack.style.height = (row.attempts / maximum * 100) + "%";
      for (const [key, color] of [["checkouts", "green"], ["denials", "red"], ["queued", "gold"]]) {
        if (!row[key]) continue;
        const segment = el("div", color);
        segment.style.flex = String(row[key]);
        stack.append(segment);
      }
    }
    column.append(stack);
    chart.append(column);
    labels.append(el("span", "chart-label", index % step === 0 ? dateLabel(row.day).slice(0, 5) : ""));
  });
  scroller.append(chart, labels);
  layout.append(axis, scroller);
  target.replaceChildren(layout);
}
function renderHeatmap(target, rows, key, denialMode) {
  if (!rows.length) return empty(target);
  const cells = new Map(rows.map((row) => [row.weekday + ":" + row.hour, row]));
  const values = rows.map((row) => denialMode ? (row.denials || 0) : (row[key] || 0));
  const max = Math.max(1, ...values);
  const grid = el("div", "heat-grid");
  grid.append(el("span"));
  for (let hour = 0; hour < 24; hour++) grid.append(el("span", "heat-label", hour % 3 === 0 ? String(hour).padStart(2, "0") : ""));
  weekdays.forEach((weekday, index) => {
    grid.append(el("span", "heat-label", weekday));
    for (let hour = 0; hour < 24; hour++) {
      const row = cells.get((index + 1) + ":" + hour) || {};
      const value = denialMode ? (row.denials || 0) : (row[key] || 0);
      const intensity = value ? .20 + .80 * value / max : 0;
      const cell = el("span", "heat-cell");
      cell.style.setProperty("--cell", "color-mix(in srgb, " + (denialMode ? "#c05242" : "#24765c") + " " + Math.round(intensity * 100) + "%, #edf2eb)");
      cell.title = weekday + ", " + String(hour).padStart(2, "0") + ":00 · " + format(value) + (denialMode ? " · доля " + rate.format(row.denial_rate || 0) : "");
      cell.tabIndex = value ? 0 : -1;
      if (value) {
        cell.addEventListener("click", () => {
          state.heatWeekday = index + 1;
          state.heatHour = hour;
          state.eventOffset = 0;
          showTab("denials");
          loadEvents();
        });
      }
      grid.append(cell);
    }
  });
  const wrap = el("div", "heat-wrap");
  wrap.append(grid);
  target.replaceChildren(wrap);
}
function renderBars(target, rows, labelOf, color = "") {
  if (!rows.length || !rows.some((row) => row.count || row.events)) return empty(target);
  const max = Math.max(1, ...rows.map((row) => row.count || row.events || 0));
  target.replaceChildren(...rows.map((row) => {
    const item = el("div", "bar-row");
    const line = el("div", "bar-line");
    const value = row.count || row.events || 0;
    line.append(el("span", "", labelOf(row)), el("strong", "", format(value)));
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill " + color);
    fill.style.width = (value / max * 100) + "%";
    track.append(fill);
    item.append(line, track);
    if (row.class) {
      item.style.cursor = "pointer";
      item.addEventListener("click", () => { $("denial-class").value = row.class; loadAll(); });
    }
    return item;
  }));
}
function ranking(target, rows, type) {
  if (!rows.length) return empty(target);
  const table = el("table");
  const head = el("thead");
  const headings = el("tr");
  ["Название", "Обращения", "Выдачи", "Отказы", "Доля отказов"].forEach((label) => {
    const th = el("th", "", label);
    th.scope = "col";
    headings.append(th);
  });
  head.append(headings);
  const body = el("tbody");
  for (const row of rows) {
    const tr = el("tr");
    const name = el("td");
    if (type === "month") {
      name.textContent = row.name;
    } else {
      const button = el("button", "drill", type === "server" ? state.serverNames[row.id] || row.name : row.name);
      button.type = "button";
      button.addEventListener("click", () => {
        const field = $(type);
        if (field && field.tagName === "SELECT" && !Array.from(field.options).some((option) => option.value === row.id)) {
          const option = el("option", "", button.textContent);
          option.value = row.id;
          field.append(option);
        }
        if (field) field.value = type === "user" ? row.name : row.id;
        if (type === "user") state.exactUser = row.id;
        loadAll();
      });
      name.append(button);
    }
    tr.append(name, el("td", "", format(row.attempts)), el("td", "", format(row.checkouts)), el("td", "", format(row.denials)), el("td", row.denials ? "rate" : "", row.attempts ? rate.format(row.denials / row.attempts) : "—"));
    body.append(tr);
  }
  table.append(head, body);
  target.replaceChildren(table);
}
function tableFrom(target, rows, columns) {
  if (!rows.length) return empty(target);
  const table = el("table");
  const head = el("thead");
  const hr = el("tr");
  columns.forEach((column) => hr.append(el("th", "", column.label)));
  head.append(hr);
  const body = el("tbody");
  rows.forEach((row) => {
    const tr = el("tr");
    columns.forEach((column) => tr.append(el("td", "", column.value(row))));
    body.append(tr);
  });
  table.append(head, body);
  target.replaceChildren(table);
}
function renderOverview(report) {
  state.report = report;
  renderMetrics(report);
  renderComparison(report);
  renderTrend(report);
  renderHeatmap($("heatmap"), report.heatmap || [], $("heat-metric").value, false);
  renderHeatmap($("heatmap-denials"), report.heatmap_denials || [], "denials", true);
  ranking($("servers-table"), report.servers, "server");
  ranking($("features-table"), report.features, "feature");
  ranking($("users-table"), report.users, "user");
  const summary = report.sessions;
  const first = el("div");
  first.append(el("span", "quiet", "Закрыто"), el("strong", "", format(summary.closed)));
  const second = el("div");
  second.append(el("span", "quiet", "Медиана / P90"), el("strong", "", duration(summary.median_seconds) + " / " + duration(summary.p90_seconds)));
  $("session-summary").replaceChildren(first, second);
  renderBars($("duration"), summary.duration, (row) => row.label);
  const period = report.period || {};
  $("from").value = period.from_day || $("from").value;
  $("to").value = period.to_day || $("to").value;
  $("active-period").textContent = (period.period_ru || "") + " · " + dateLabel(period.from_day) + " — " + dateLabel(period.to_day) + " · МСК";
  const notes = [...(period.notes || [])];
  if (report.quality && report.quality.length) notes.push("Есть серверы с неполным журналом возвратов.");
  $("status-line").textContent = [
    "Опубликовано: " + (period.published_at || "—"),
    "Источники: " + format(period.servers_loaded),
    period.incomplete_last_day ? "Последний день неполный" : "",
    notes.join(" "),
  ].filter(Boolean).join(" · ");
}
function renderDenials(report) {
  state.denials = report;
  $("denial-filter-note").textContent = report.filter_note || "";
  renderBars($("denial-classes"), report.classes || [], (row) => row.label + " · " + rate.format(row.share_of_denials || 0), "red");
  tableFrom($("denial-class-table"), report.classes || [], [
    { label: "Класс", value: (row) => row.label },
    { label: "События", value: (row) => format(row.events) },
    { label: "Доля отказов", value: (row) => rate.format(row.share_of_denials || 0) },
    { label: "Доля обращений", value: (row) => rate.format(row.share_of_attempts || 0) },
    { label: "Пользователи", value: (row) => format(row.users) },
    { label: "Серверы", value: (row) => format(row.servers) },
    { label: "Фичи", value: (row) => format(row.features) },
    { label: "Изменение", value: (row) => row.change_note || "—" },
  ]);
  $("denial-class-note").textContent = (report.class_sum_matches ? "Сумма классов совпадает с DENIED: " : "Сумма классов расходится с DENIED: ")
    + format(report.class_sum) + " из " + format(report.denials) + ". " + ((report.ambiguous && report.ambiguous.note) || "");
  tableFrom($("denial-class-trend"), (report.classes || []).filter((row) => row.peak_day), [
    { label: "Класс", value: (row) => row.label },
    { label: "Пиковый день", value: (row) => dateLabel(row.peak_day) },
    { label: "Отказы в пике", value: (row) => format(row.peak_events) },
    { label: "Дней с отказами", value: (row) => format((row.trend || []).length) },
  ]);
  renderBars($("denial-codes"), report.codes || [], (row) => (row.code ? row.code + " · " : "") + row.label, "red");
  const incidents = report.incidents || {};
  $("incidents").replaceChildren(
    metric("События отказа", format(incidents.events), "DENIED"),
    metric("Инциденты", format(incidents.incidents), "Окно " + format(incidents.window_minutes) + " мин"),
    metric("Пользователи", format(incidents.users), incidents.note || "")
  );
  $("unsupported-note").textContent = report.unsupported_note || "Отдельно от DENIED, с причинами";
  tableFrom($("unsupported"), report.unsupported_reasons || [], [
    { label: "Фича", value: (row) => row.feature || "—" },
    { label: "Код", value: (row) => row.code || "—" },
    { label: "Причина", value: (row) => row.reason || row.label || "—" },
    { label: "События", value: (row) => format(row.events) },
    { label: "Пользователи", value: (row) => format(row.users) },
    { label: "Связь", value: (row) => row.link || "—" },
  ]);
  const queue = report.queue || {};
  $("queue-note").textContent = queue.note || report.queue_note || "";
  $("queue-metrics").replaceChildren(
    metric("События очереди", format(queue.events), "QUEUED, не отказ"),
    metric("Пользователи", format(queue.users), "Серверов: " + format(queue.servers) + " · фич: " + format(queue.features)),
    metric("Выдача после очереди", format(queue.linked), "Без связи: " + format(queue.unlinked)),
    metric("Интервал до выдачи", queue.median_seconds == null ? "—" : duration(queue.median_seconds), queue.linked ? "Медиана по прослеженным выдачам" : "Связь не прослеживается")
  );
  tableFrom($("denial-matrix"), report.matrix || [], [
    { label: "Сервер", value: (row) => row.server_id },
    { label: "Фича", value: (row) => row.feature },
    { label: "Отказы", value: (row) => format(row.denials) },
    { label: "Доля", value: (row) => rate.format(row.denial_rate || 0) },
    { label: "Классы", value: (row) => (row.classes || []).map((item) => item.label + " " + rate.format(item.share || 0)).join(", ") || "—" },
    { label: "Занятость при отказе", value: (row) => row.occupancy_at_denial_median == null ? "—" : format(row.occupancy_at_denial_median) },
    { label: "Пользователи", value: (row) => format(row.denied_users) },
    { label: "Пик", value: (row) => format(row.observed_peak) + (row.peak_hour == null ? "" : " · " + String(row.peak_hour).padStart(2, "0") + ":00") },
    { label: "Пиковые интервалы", value: (row) => format(row.peak_interval_count) },
    { label: "Повторяемость", value: (row) => format(row.recurrence_days) + " дн. · " + rate.format(row.recurrence_share || 0) },
  ]);
  const box = $("correlations");
  box.replaceChildren(...(report.correlations || []).map((row) => {
    const item = el("p", "quiet", (row.hypothesis || "") + " Окно: " + row.window + ". Наблюдений: " + format(row.observations) + " из " + format(row.base) + " (" + rate.format(row.share || 0) + "). Это гипотеза.");
    return item;
  }));
}
function renderEvents(payload) {
  const total = payload.total || 0;
  const offset = payload.offset || 0;
  const limit = payload.limit || 50;
  $("events-page").textContent = total ? (offset + 1) + "–" + Math.min(offset + limit, total) + " из " + format(total) : "Нет записей";
  $("events-caption").textContent = state.heatWeekday
    ? "Интервал: " + weekdays[state.heatWeekday - 1] + ", " + String(state.heatHour).padStart(2, "0") + ":00 МСК"
    : "Детализация с исходной позицией";
  tableFrom($("denial-events"), payload.events || [], [
    { label: "Время МСК", value: (row) => row.ts_msk || "—" },
    { label: "Сервер", value: (row) => row.server_id },
    { label: "Фича", value: (row) => row.feature || "—" },
    { label: "Пользователь", value: (row) => (row.username || "—") + "@" + (row.client_host || "—") },
    { label: "Код", value: (row) => row.error_code || "—" },
    { label: "Текст", value: (row) => row.reason_ru || row.reason || "—" },
    { label: "Источник", value: (row) => "стр. " + row.line_no + "/" + row.record_no },
  ]);
}
function renderLifecycle(report) {
  state.lifecycle = report;
  $("life-metrics").replaceChildren(
    metric("OUT", format(report.events.checkouts), "События выдачи"),
    metric("IN", format(report.events.checkins), "События возврата"),
    metric("Закрытые сеансы", format(report.sessions.closed), "Связанные возвраты"),
    metric("Прерванные", format(report.sessions.interrupted), "Перезапуск или обрыв журнала"),
    metric("Открытые", format(report.sessions.open), "Незавершённое наблюдение"),
    metric("Медиана", duration(report.sessions.median_seconds), "P95 " + duration(report.sessions.p95_seconds))
  );
  tableFrom($("life-servers"), report.servers || [], [
    { label: "Сервер", value: (row) => row.server_id },
    { label: "OUT", value: (row) => format(row.outs) },
    { label: "IN", value: (row) => format(row.inns) },
    { label: "IN/OUT", value: (row) => row.in_out_ratio == null ? "—" : rate.format(row.in_out_ratio) },
    { label: "Качество", value: (row) => row.quality },
    { label: "Выводы о длительности", value: (row) => row.hold_conclusions_allowed ? "допустимы" : "ограничены" },
  ]);
  const off = report.offhours || {};
  $("life-offhours").replaceChildren(
    metric("Выходные выдачи", format(off.weekend_checkouts), "Суббота и воскресенье, МСК"),
    metric("Вне рабочего времени", format(off.outside_work_checkouts), "Окно " + format(off.work_start) + ":00–" + format(off.work_end) + ":00"),
    metric("Длительные удержания", format((report.sessions || {}).long_holds), "Порог " + format((report.settings || {}).long_hold_hours) + " ч"),
    metric("P90", duration((report.sessions || {}).p90_seconds), "Закрытые сеансы периода")
  );
  tableFrom($("holders"), report.holders || [], [
    { label: "Сервер", value: (row) => row.server_id },
    { label: "Фича", value: (row) => row.feature || "—" },
    { label: "Пользователь", value: (row) => row.username || "—" },
    { label: "Статус", value: (row) => row.status + (row.incomplete_observation ? " · неполное наблюдение" : "") },
    { label: "Длительность", value: (row) => duration(row.duration_sec) },
  ]);
}
function renderPools(report) {
  state.pools = report;
  tableFrom($("pools-table"), report.pools || [], [
    { label: "Сервер", value: (row) => row.server_id },
    { label: "Фича", value: (row) => row.feature },
    { label: "Спрос", value: (row) => format(row.attempts) },
    { label: "Отказы ёмкости", value: (row) => format(row.capacity_denials) },
    { label: "Повторы", value: (row) => format(row.retry_events) },
    { label: "Резерв", value: (row) => format(row.reserved_denials) },
    { label: "Пик", value: (row) => format(row.observed_peak) },
    { label: "Высокая занятость", value: (row) => rate.format(row.high_occupancy_share || 0) },
    { label: "Отказы/день", value: (row) => format(row.capacity_denial_per_day) },
    { label: "Долгие", value: (row) => format(row.long_holds) },
    { label: "Освобождение", value: (row) => duration(row.median_release_seconds) },
    { label: "Ёмкость", value: (row) => row.capacity_known ? String(row.confirmed_capacity) : "неизвестна" },
    { label: "Статус", value: (row) => row.problem_status === "confirmed" ? "подтверждено" : "гипотеза" },
    { label: "Оценка", value: (row) => row.assessment_ru },
  ]);
  const profile = (report.pools || []).filter((row) => (row.observed_peak || 0) > 0).slice(0, 12);
  if (!profile.length) empty($("pool-profile"), "Нет наблюдаемой одновременной занятости.");
  else {
    $("pool-profile").replaceChildren(...profile.map((row) => {
      const bands = (row.occupancy_profile || []).map((band) => band.label + " " + rate.format(band.share || 0)).join(" · ");
      const when = row.capacity_denial_events
        ? "Отказы ёмкости: " + format(row.capacity_denial_events) + ", " + format(row.capacity_denial_per_day) + " в день, "
          + dateLabel(row.capacity_denial_first) + " — " + dateLabel(row.capacity_denial_last)
          + (row.capacity_denial_peak_hour == null ? "" : ", чаще в " + String(row.capacity_denial_peak_hour).padStart(2, "0") + ":00")
        : "Подтверждённых отказов по ёмкости нет.";
      const basis = row.occupancy_basis === "capacity" ? "от известной ёмкости" : "от наблюдаемого пика";
      return el("p", "", row.server_id + " " + row.feature + " · пик " + format(row.observed_peak)
        + " · высокая занятость " + rate.format(row.high_occupancy_share || 0) + " " + basis
        + ". Профиль: " + bands + ". " + when);
    }));
  }
  const compareRows = [];
  (report.same_feature_servers || []).forEach((group) => {
    (group.servers || []).forEach((row) => compareRows.push({ feature: group.feature, ...row }));
  });
  tableFrom($("pool-compare"), compareRows, [
    { label: "Фича", value: (row) => row.feature },
    { label: "Сервер", value: (row) => row.server_id },
    { label: "Спрос", value: (row) => format(row.attempts) },
    { label: "Отказы ёмкости", value: (row) => format(row.capacity_denials) },
    { label: "Пик", value: (row) => format(row.observed_peak) },
    { label: "Ёмкость", value: (row) => row.capacity_known ? String(row.confirmed_capacity) : "неизвестна" },
    { label: "Оценка", value: (row) => row.assessment_ru },
  ]);
  const scenarios = report.scenarios || [];
  if (!scenarios.length) return empty($("scenarios"), "Сценарии появятся при отказах, долгих удержаниях или сравнении серверов.");
  $("scenarios").replaceChildren(...scenarios.map((row) => {
    const licenses = row.licenses_absolute != null
      ? "абсолютная оценка: " + format(row.licenses_absolute)
      : (row.licenses_range ? "диапазон: " + (row.licenses_range.note || "без абсолютного числа") : "абсолютное число не подтверждено");
    return el("p", "", (row.confirmed ? "Подтверждено: " : "Гипотеза: ") + (row.server_id || "") + " " + (row.feature || "") + " — " + (row.effect || "") + " Допущение: " + (row.assumption || "") + " Расчёт: " + licenses + ".");
  }));
}
function llmTime(value) {
  if (!value) return "—";
  return String(value).replace("T", " ").replace("+03:00", " МСК");
}
function llmStatusLabel(status) {
  return {
    idle: "отчёт ещё не формировался",
    running: "формируется",
    done: "готов",
    error: "ошибка генерации",
    cancelled: "отменён",
  }[status] || status || "нет данных";
}
function setLlmButtons(status, hasReport) {
  const running = status === "running";
  $("llm-run").hidden = running || hasReport;
  $("llm-retry").hidden = running || !hasReport;
  $("llm-cancel").hidden = !running;
  $("llm-run").disabled = running;
  $("llm-retry").disabled = running;
}
function renderLlm(payload) {
  state.llmLatest = payload;
  const report = payload.report;
  const job = payload.job || payload.attempt || {};
  const status = (payload.job && payload.job.status) || payload.status || (report && report.status) || "idle";
  const model = payload.model || (payload.llm && payload.llm.model) || job.model || "—";
  const formed = payload.finished_at || payload.created_at || job.finished_at || job.created_at;
  const version = payload.data_version || job.data_version || "—";
  const modelNote = payload.llm && payload.llm.ok
    ? "Модель доступна."
    : ((payload.llm && payload.llm.error) || "Модель недоступна.") + " Сводка и SQL-отчёт доступны.";
  $("llm-status").textContent = "Статус: " + llmStatusLabel(status) + ". " + modelNote;
  $("llm-meta").textContent = [
    "Модель: " + model,
    "Время формирования: " + llmTime(formed),
    "Версия данных: " + version,
    payload.calc_version ? "Версия расчёта: " + payload.calc_version : "",
  ].filter(Boolean).join(" · ");
  $("llm-stale").hidden = !payload.stale;
  $("llm-stale").textContent = payload.stale
    ? "Показан ранее сформированный отчёт. Данные или фильтры изменились, его нужно сформировать заново."
    : "";
  const hasReport = Boolean(report && report.result);
  setLlmButtons(status, hasReport || payload.stale);
  if (status === "running") {
    if (!hasReport) empty($("llm-report"), "Формируется отчёт модели по текущему периоду…");
  } else if (status === "error" && !hasReport) {
    empty($("llm-report"), (job.error || payload.error || "Не удалось сформировать отчёт.") + " SQL-показатели сохранены.");
  } else if (status === "cancelled" && !hasReport) {
    empty($("llm-report"), "Формирование отчёта отменено. Можно запустить повтор.");
  } else if (!hasReport) {
    empty($("llm-report"), "Нажмите «Глубокий анализ LLM», чтобы сформировать отчёт по текущему периоду.");
  }
  if (!hasReport) {
    $("llm-download").href = "#";
    return;
  }
  const body = report.result.report || {};
  const wrap = el("div", "llm-body");
  const textOf = (value) => {
    if (value == null || value === "") return "—";
    if (typeof value === "string") return value;
    return JSON.stringify(value, null, 2);
  };
  [["summary", "Резюме"], ["denials", "Причины отказов"], ["pools", "Пулы"], ["lifecycle", "Возвраты"], ["management", "Управление"], ["confidence", "Достоверность"]].forEach(([key, title]) => {
    wrap.append(el("h3", "", title), el("p", "", textOf(body[key])));
  });
  (body.recommendations || []).forEach((item) => wrap.append(el("p", "", "[" + (item.priority || "") + "] " + (item.action || ""))));
  if (status === "running") wrap.prepend(el("p", "quiet", "Показан предыдущий отчёт, пока формируется новый."));
  $("llm-report").replaceChildren(wrap);
  if (report.id) $("llm-download").href = "/api/llm/report/" + report.id + "/markdown";
}
function showTab(tab) {
  state.tab = tab;
  document.querySelectorAll("[data-tab]").forEach((button) => button.classList.toggle("active", button.dataset.tab === tab));
  document.querySelectorAll(".tab-panel").forEach((panel) => { panel.hidden = panel.id !== "tab-" + tab; });
  persist();
}
function blockError(target, error) {
  if (!target) return;
  empty(target, error.message || "Блок недоступен.");
}
function eventsQuery() {
  const query = params();
  query.set("kind", "denied");
  query.set("limit", "50");
  query.set("offset", String(state.eventOffset || 0));
  if (state.heatWeekday) query.set("weekday", String(state.heatWeekday));
  if (state.heatHour != null) query.set("hour", String(state.heatHour));
  return query.toString();
}
async function loadEvents(signal) {
  const payload = await requestJson("/api/analytics/events?" + eventsQuery(), signal);
  renderEvents(payload);
}
async function loadRanking(signal) {
  const query = params();
  query.set("kind", $("rank-kind").value);
  query.set("sort", $("rank-sort").value);
  query.set("limit", "50");
  query.set("offset", String(state.rankOffset || 0));
  const payload = await requestJson("/api/analytics/ranking?" + query.toString(), signal);
  ranking($("rank-full"), payload.rows || [], $("rank-kind").value === "users" ? "user" : ($("rank-kind").value === "servers" ? "server" : "feature"));
  const total = payload.total || 0;
  const offset = payload.offset || 0;
  $("rank-page").textContent = total ? (offset + 1) + "–" + Math.min(offset + (payload.limit || 50), total) + " из " + format(total) : "Нет строк";
}
async function loadAll() {
  if (!state.ready) return;
  state.request?.abort();
  const controller = new AbortController();
  state.request = controller;
  const query = params().toString();
  persist();
  state.rankOffset = 0;
  $("notice").hidden = true;
  $("export").href = "/api/export.csv?" + query;
  $("export-summary").href = "/api/export/summary.csv?" + query;
  $("status-line").textContent = "Загрузка блоков отчёта…";
  const jobs = [
    requestJson("/api/analytics?" + query, controller.signal).then(renderOverview).catch((error) => { if (error.name !== "AbortError") blockError($("metrics"), error); }),
    requestJson("/api/analytics/denials?" + query, controller.signal).then(renderDenials).catch((error) => { if (error.name !== "AbortError") blockError($("denial-classes"), error); }),
    loadEvents(controller.signal).catch((error) => { if (error.name !== "AbortError") blockError($("denial-events"), error); }),
    requestJson("/api/analytics/lifecycle?" + query, controller.signal).then(renderLifecycle).catch((error) => { if (error.name !== "AbortError") blockError($("life-metrics"), error); }),
    requestJson("/api/analytics/pools?" + query, controller.signal).then(renderPools).catch((error) => { if (error.name !== "AbortError") blockError($("pools-table"), error); }),
    requestJson("/api/llm/report?" + query, controller.signal).then(renderLlm).catch((error) => { if (error.name !== "AbortError") $("llm-status").textContent = error.message; }),
    loadRanking(controller.signal).catch((error) => { if (error.name !== "AbortError") blockError($("rank-full"), error); }),
  ];
  await Promise.allSettled(jobs);
}
async function pollLlm(id, signal) {
  for (let step = 0; step < 160; step++) {
    const payload = await requestJson("/api/llm/report/" + id, signal);
    const latest = await requestJson("/api/llm/report?" + params().toString(), signal);
    latest.job = payload.status === "running" ? payload : latest.job;
    latest.status = payload.status;
    latest.model = payload.model || latest.model;
    latest.created_at = payload.created_at || latest.created_at;
    latest.finished_at = payload.finished_at || latest.finished_at;
    latest.data_version = payload.data_version || latest.data_version;
    if (payload.status !== "running") {
      if (payload.status === "done") latest.report = payload;
      latest.attempt = payload;
      renderLlm(latest);
      return payload;
    }
    renderLlm(latest);
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  throw new Error("Модель не успела ответить");
}
async function startLlm(force) {
  const query = params();
  if (force) query.set("force", "true");
  state.llmPoll?.abort();
  const controller = new AbortController();
  state.llmPoll = controller;
  $("llm-status").textContent = force ? "Повторно формируется отчёт модели…" : "Формируется отчёт модели…";
  setLlmButtons("running", Boolean(state.llmLatest && state.llmLatest.report));
  try {
    const started = await requestJson("/api/llm/report?" + query.toString(), controller.signal, { method: "POST" });
    state.llmJob = started.id;
    if (started.status === "running") await pollLlm(started.id, controller.signal);
    else {
      const latest = await requestJson("/api/llm/report?" + params().toString(), controller.signal);
      renderLlm(latest);
    }
  } catch (error) {
    if (error.name === "AbortError") return;
    $("llm-status").textContent = error.message + " Сводка и SQL-отчёт доступны.";
    setLlmButtons("error", Boolean(state.llmLatest && state.llmLatest.report));
  }
}
async function init() {
  restore();
  try {
    const meta = await requestJson("/api/meta");
    state.meta = meta;
    const servers = meta.servers || [];
    state.serverNames = Object.fromEntries(servers.map((server) => [server.server_id, server.title]));
    fillSelect("server", servers.map((server) => [server.server_id, server.title]));
    fillSelect("feature", (meta.features || []).map((name) => [name, name]));
    restore();
    const pieces = [];
    if (meta.range) pieces.push("Журналы: " + dateLabel(meta.range.from) + " — " + dateLabel(meta.range.to));
    else pieces.push("В базе пока нет событий.");
    if (servers.length) pieces.push("Серверов: " + format(servers.length));
    if (meta.ingested_at) pieces.push("Публикация: " + meta.ingested_at);
    $("source").textContent = pieces.join(" · ");
    markPeriod(state.period === "custom" ? "" : state.period);
    showTab(state.tab);
    state.ready = true;
    await loadAll();
  } catch (error) {
    $("source").textContent = "Не удалось получить сведения о журналах.";
    $("notice").textContent = error.message;
    $("notice").hidden = false;
  }
}
$("filters").addEventListener("submit", (event) => {
  event.preventDefault();
  const period = state.report && state.report.period;
  const datesChanged = !period || $("from").value !== (period.from_day || "") || $("to").value !== (period.to_day || "");
  if (datesChanged) {
    state.period = "custom";
    markPeriod("");
  }
  state.heatWeekday = null;
  state.heatHour = null;
  state.eventOffset = 0;
  loadAll();
});
document.querySelectorAll("[data-period]").forEach((button) => button.addEventListener("click", () => {
  state.period = button.dataset.period;
  $("from").value = "";
  $("to").value = "";
  state.heatWeekday = null;
  state.heatHour = null;
  state.eventOffset = 0;
  markPeriod(state.period);
  loadAll();
}));
document.querySelectorAll("[data-tab]").forEach((button) => button.addEventListener("click", () => showTab(button.dataset.tab)));
$("reset").addEventListener("click", () => {
  state.exactUser = null;
  state.period = "month";
  for (const id of ["server", "feature", "user", "from", "to", "denial-class"]) $(id).value = "";
  markPeriod("month");
  state.heatWeekday = null;
  state.heatHour = null;
  state.eventOffset = 0;
  loadAll();
});
$("rank-kind").addEventListener("change", () => { state.rankOffset = 0; loadRanking(); });
$("rank-sort").addEventListener("change", () => { state.rankOffset = 0; loadRanking(); });
$("rank-prev").addEventListener("click", () => { state.rankOffset = Math.max(0, state.rankOffset - 50); loadRanking(); });
$("rank-next").addEventListener("click", () => { state.rankOffset += 50; loadRanking(); });
$("events-prev").addEventListener("click", () => { state.eventOffset = Math.max(0, state.eventOffset - 50); loadEvents(); });
$("events-next").addEventListener("click", () => { state.eventOffset += 50; loadEvents(); });
$("user").addEventListener("input", () => { state.exactUser = null; });
$("heat-metric").addEventListener("change", () => { if (state.report) renderHeatmap($("heatmap"), state.report.heatmap || [], $("heat-metric").value, false); });
$("llm-run").addEventListener("click", () => startLlm(false));
$("llm-retry").addEventListener("click", () => startLlm(true));
$("llm-cancel").addEventListener("click", async () => {
  if (!state.llmJob) return;
  state.llmPoll?.abort();
  await requestJson("/api/llm/report/" + state.llmJob + "/cancel", undefined, { method: "POST" });
  const latest = await requestJson("/api/llm/report?" + params().toString());
  latest.status = "cancelled";
  renderLlm(latest);
});
init();
