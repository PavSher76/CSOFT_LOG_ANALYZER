"use strict";

const $ = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 2 });
const rate = new Intl.NumberFormat("ru-RU", { style: "percent", maximumFractionDigits: 1 });
const weekdays = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"];
const state = {
  meta: null, report: null, denials: null, lifecycle: null, pools: null,
  request: null, serverNames: {}, exactUser: null, ready: false, period: "month",
  tab: "overview", llmJob: null, llmPoll: null, llmLatest: null,
  tableSort: {}, rankDir: "desc",
  rankOffset: 0, eventOffset: 0, heatWeekday: null, heatHour: null,
};
const RANK_SORT_KEYS = {
  name: "name", attempts: "attempts", checkouts: "checkouts", denials: "denials",
  rate: "rate", denied_users: "users", hold_seconds: "hold", observed_peak: "peak",
};
const RANK_SORT_COLUMNS = {
  name: "name", attempts: "attempts", checkouts: "checkouts", denials: "denials",
  rate: "rate", users: "denied_users", hold: "hold_seconds", peak: "observed_peak",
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
function featureDescription(name) {
  const descriptions = (state.meta && state.meta.feature_descriptions) || {};
  return descriptions[name] || "Описание этой фичи в справочнике не задано.";
}
function featureTip(name, content) {
  if (!name) return "—";
  const wrap = el("span", "feature-tip");
  wrap.tabIndex = 0;
  const text = featureDescription(name);
  wrap.title = text;
  wrap.setAttribute("aria-label", name + ". " + text);
  if (content) wrap.append(content);
  else wrap.append(document.createTextNode(name));
  wrap.append(el("span", "feature-tip-text", text));
  return wrap;
}
function fillCell(td, value) {
  if (value instanceof Node) td.append(value);
  else td.textContent = value == null ? "" : String(value);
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
  history.replaceState(null, "", "/?" + query.toString());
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
    months.id = "compare-months";
    quarters.id = "compare-quarters";
    tableFrom(months, comparison.months || [], [
      { key: "month", label: "Месяц", value: (row) => row.month, sort: (row) => row.month },
      { key: "coverage", label: "Покрытие", value: (row) => row.coverage || "—", sort: (row) => row.coverage || "" },
      { key: "attempts", label: "Обращения", numeric: true, value: (row) => format(row.attempts), sort: (row) => row.attempts },
      { key: "checkouts", label: "Выдачи", numeric: true, value: (row) => format(row.checkouts), sort: (row) => row.checkouts },
      { key: "denials", label: "Отказы", numeric: true, value: (row) => format(row.denials), sort: (row) => row.denials },
      { key: "checkins", label: "Возвраты", numeric: true, value: (row) => format(row.checkins), sort: (row) => row.checkins },
      { key: "denial_rate", label: "Доля отказов", numeric: true, value: (row) => rate.format(row.denial_rate || 0), sort: (row) => row.denial_rate },
    ]);
    tableFrom(quarters, comparison.quarters || [], [
      { key: "quarter", label: "Квартал", value: (row) => row.quarter, sort: (row) => row.quarter },
      { key: "coverage", label: "Покрытие", value: (row) => row.coverage || "—", sort: (row) => row.coverage || "" },
      { key: "attempts", label: "Обращения", numeric: true, value: (row) => format(row.attempts), sort: (row) => row.attempts },
      { key: "checkouts", label: "Выдачи", numeric: true, value: (row) => format(row.checkouts), sort: (row) => row.checkouts },
      { key: "denials", label: "Отказы", numeric: true, value: (row) => format(row.denials), sort: (row) => row.denials },
      { key: "checkins", label: "Возвраты", numeric: true, value: (row) => format(row.checkins), sort: (row) => row.checkins },
      { key: "denial_rate", label: "Доля отказов", numeric: true, value: (row) => rate.format(row.denial_rate || 0), sort: (row) => row.denial_rate },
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
    { key: "label", label: "Показатель", value: (row) => labels[row.key] || row.key, sort: (row) => labels[row.key] || row.key },
    { key: "current", label: "Текущий период", numeric: true, value: (row) => row.key === "denial_rate" ? rate.format(row.current || 0) : format(row.current), sort: (row) => row.current },
    { key: "previous", label: "Предыдущий " + (previous.from_day || "") + " — " + (previous.to_day || ""), numeric: true, value: (row) => row.key === "denial_rate" ? rate.format(row.previous || 0) : format(row.previous), sort: (row) => row.previous },
    { key: "ratio", label: "Изменение", numeric: true, value: (row) => row.ratio == null ? "—" : rate.format(row.ratio), sort: (row) => row.ratio },
  ]);
  if (!comparison.complete) {
    target.append(el("p", "quiet", comparison.limitation || "Предыдущий период покрыт журналами не полностью."));
  }
}
function trendPrevious(report) {
  const compare = report.trend_compare || {};
  if (compare.mode === "long_term") {
    return (report.trend || []).map((row, index, rows) => index ? rows[index - 1] : null);
  }
  return report.trend_previous || [];
}
const trendSeries = [
  { key: "attempts", label: "Обращения", color: "#1f4e79" },
  { key: "checkouts", label: "Выдачи", color: "#24765c" },
  { key: "denials", label: "Отказы", color: "#c05242" },
  { key: "checkins", label: "Возвраты", color: "#a96f16" },
];
const trendRate = { key: "denial_rate", label: "Доля отказов", color: "#6b4c9a" };
const trendHidden = new Set();
let trendShowPrevious = true;
let trendObserver;

function trendSvg(tag, attributes = {}, content = "") {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value));
  if (content) node.textContent = content;
  return node;
}
function trendDate(value, granularity, short = false) {
  const day = String(value || "");
  if (!day) return "—";
  if (granularity === "month") return day.slice(5, 7) + "." + day.slice(0, 4);
  const date = short ? day.slice(5, 7) && day.slice(8, 10) + "." + day.slice(5, 7) : dateLabel(day);
  return granularity === "hour" ? date + " " + day.slice(11, 16) : date;
}
function trendValue(row, key) {
  if (!row || row[key] == null || (key === "denial_rate" && !row.attempts)) return null;
  return Number(row[key]);
}
function trendScale(maximum) {
  const rough = Math.max(1, maximum) / 5;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = Math.max(1, ([1, 2, 2.5, 5, 10].find((n) => n * power >= rough) || 10) * power);
  const top = Math.ceil(Math.max(1, maximum) / step) * step;
  return Array.from({ length: Math.round(top / step) + 1 }, (_, i) => i * step);
}
function trendChart({ data, previous, series, width, granularity, percent = false, onSelect }) {
  const height = percent ? 166 : 290;
  const left = 64, right = width - 18, top = 14, bottom = height - 33;
  const x = (index) => data.length === 1 ? (left + right) / 2 : left + index * (right - left) / (data.length - 1);
  const maximum = [...data, ...previous].reduce((max, row) => series.reduce((value, item) => Math.max(value, trendValue(row, item.key) || 0), max), 0);
  const ticks = percent ? [0, .25, .5, .75, 1] : trendScale(maximum);
  const y = (value) => bottom - value / ticks[ticks.length - 1] * (bottom - top);
  const svg = trendSvg("svg", { viewBox: `0 0 ${width} ${height}`, width, height, class: "trend-chart", role: "img", tabindex: 0,
    "aria-label": (percent ? "Доля отказов" : "Количество событий") + ". Стрелки влево и вправо выбирают интервал." });
  const line = (x1, y1, x2, y2, className) => trendSvg("line", { x1, y1, x2, y2, class: className });
  for (const tick of ticks) {
    svg.append(line(left, y(tick), right, y(tick), tick === 0 ? "trend-axis" : "trend-grid"));
    const label = percent ? rate.format(tick) : new Intl.NumberFormat("ru-RU", { notation: "compact", maximumFractionDigits: 1 }).format(tick);
    svg.append(trendSvg("text", { x: left - 10, y: y(tick) + 4, "text-anchor": "end", class: "trend-tick" }, label));
  }
  const labelCount = Math.min(data.length, Math.max(2, Math.floor((right - left) / (granularity === "hour" ? 110 : 76)) + 1));
  const indices = Array.from({ length: labelCount }, (_, i) => labelCount === 1 ? 0 : Math.round(i * (data.length - 1) / (labelCount - 1)));
  indices.forEach((index) => {
    const position = x(index);
    svg.append(line(position, top, position, bottom, "trend-grid-vertical"));
    svg.append(trendSvg("text", { x: position, y: bottom + 21, class: "trend-tick", "text-anchor": index === 0 && data.length > 1 ? "start" : index === data.length - 1 && data.length > 1 ? "end" : "middle" }, trendDate(data[index].day, granularity, true)));
  });
  function draw(rows, dashed) {
    for (const item of series) {
      let connected = false;
      let path = "";
      rows.slice(0, data.length).forEach((row, index) => {
        const value = trendValue(row, item.key);
        if (value == null) { connected = false; return; }
        path += `${connected ? "L" : "M"}${x(index).toFixed(2)} ${y(value).toFixed(2)} `;
        connected = true;
      });
      svg.append(trendSvg("path", { d: path, fill: "none", stroke: item.color, class: dashed ? "trend-line trend-previous" : "trend-line" }));
      rows.slice(0, data.length).forEach((row, index) => {
        const value = trendValue(row, item.key);
        if (value != null && trendValue(rows[index - 1], item.key) == null && trendValue(rows[index + 1], item.key) == null) {
          svg.append(trendSvg("circle", { cx: x(index), cy: y(value), r: 3, fill: item.color, opacity: dashed ? .55 : 1 }));
        }
      });
    }
  }
  draw(previous, true);
  draw(data, false);
  const guide = line(left, top, left, bottom, "trend-guide");
  svg.append(guide);
  const markers = trendSvg("g");
  svg.append(markers);
  let selected = data.length - 1;
  function update(index) {
    selected = index;
    guide.setAttribute("x1", x(index));
    guide.setAttribute("x2", x(index));
    markers.replaceChildren(...series.flatMap((item) => {
      const value = trendValue(data[index], item.key);
      return value == null ? [] : [trendSvg("circle", { cx: x(index), cy: y(value), r: 4, fill: item.color, stroke: "white", "stroke-width": 1.5 })];
    }));
  }
  svg.addEventListener("pointermove", (event) => {
    const rect = svg.getBoundingClientRect();
    const position = (event.clientX - rect.left) * width / rect.width;
    onSelect(Math.max(0, Math.min(data.length - 1, Math.round((position - left) / (right - left) * (data.length - 1)))));
  });
  svg.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    onSelect(event.key === "Home" ? 0 : event.key === "End" ? data.length - 1 : Math.max(0, Math.min(data.length - 1, selected + (event.key === "ArrowLeft" ? -1 : 1))));
  });
  return { svg, update };
}
function renderTrend(report) {
  const target = $("trend");
  if (trendObserver) trendObserver.disconnect();
  const granularity = { month: "месяцам", week: "неделям", day: "дням", hour: "часам" }[report.granularity] || "интервалам";
  const compare = report.trend_compare || {};
  $("trend-caption").textContent = "По " + granularity + " · МСК. " + (compare.note || "");
  const data = report.trend;
  if (!data.length) return empty(target);
  const previous = trendPrevious(report);
  const hasPrevious = previous.some(Boolean);
  const toolbar = el("div", "trend-toolbar");
  const legend = el("div", "legend trend-legend");
  const compareLabel = el("label", "trend-compare");
  const toggle = el("input");
  toggle.type = "checkbox";
  toggle.checked = hasPrevious && trendShowPrevious;
  toggle.disabled = !hasPrevious;
  compareLabel.append(toggle, el("span", "trend-dash"), document.createTextNode("Предыдущий период"));
  toolbar.append(legend, compareLabel);
  const charts = el("div", "trend-plots");
  const counts = el("div", "trend-plot");
  const percent = el("div", "trend-plot");
  const details = el("div", "trend-details");
  details.setAttribute("aria-live", "polite");
  charts.append(el("h3", "trend-heading", "Количество событий"), counts, el("h3", "trend-heading trend-rate-heading", "Доля отказов · %"), percent);
  target.replaceChildren(toolbar, charts, details);
  let selected = data.length - 1;
  let plots = [];
  let lastWidth = 0;
  function select(index) {
    selected = index;
    for (const plot of plots) plot.update(index);
    const row = data[index], prev = trendShowPrevious ? previous[index] : null;
    const heading = el("div", "trend-detail-date", trendDate(row.day, report.granularity));
    if (prev) heading.append(el("span", "quiet", "Сравнение: " + trendDate(prev.day, report.granularity)));
    const metrics = el("div", "trend-detail-metrics");
    for (const item of [...trendSeries, trendRate]) {
      const value = (point) => {
        const v = trendValue(point, item.key);
        return v == null ? "—" : item === trendRate ? rate.format(v) : format(v);
      };
      const metric = el("div", "trend-detail-metric");
      const label = el("span", "quiet", item.label);
      const current = el("strong", "", value(row));
      current.style.color = item.color;
      metric.append(label, current);
      if (prev) metric.append(el("span", "quiet", "Было " + value(prev)));
      metrics.append(metric);
    }
    details.replaceChildren(heading, metrics);
  }
  function draw() {
    const width = Math.max(280, Math.round(charts.clientWidth || 900));
    lastWidth = width;
    const common = { data, previous: trendShowPrevious ? previous : [], width, granularity: report.granularity, onSelect: select };
    const visible = trendSeries.filter((item) => !trendHidden.has(item.key));
    plots = [trendChart({ ...common, series: visible }), trendChart({ ...common, series: [trendRate], percent: true })];
    counts.replaceChildren(plots[0].svg);
    percent.replaceChildren(plots[1].svg);
    select(selected);
  }
  for (const item of trendSeries) {
    const button = el("button", "trend-series", item.label);
    button.type = "button";
    button.style.setProperty("--series-color", item.color);
    button.setAttribute("aria-pressed", String(!trendHidden.has(item.key)));
    button.addEventListener("click", () => {
      if (trendHidden.has(item.key)) trendHidden.delete(item.key);
      else trendHidden.add(item.key);
      button.setAttribute("aria-pressed", String(!trendHidden.has(item.key)));
      draw();
    });
    legend.append(button);
  }
  toggle.addEventListener("change", () => { trendShowPrevious = toggle.checked; draw(); });
  draw();
  trendObserver = new ResizeObserver(() => {
    if (charts.clientWidth && Math.max(280, Math.round(charts.clientWidth)) !== lastWidth) draw();
  });
  trendObserver.observe(charts);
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
function nextSort(current, key, numeric) {
  if (current && current.key === key) return { key, dir: current.dir === "asc" ? "desc" : "asc" };
  return { key, dir: numeric ? "desc" : "asc" };
}
function compareSortValues(left, right, dir) {
  const leftEmpty = left == null || left === "";
  const rightEmpty = right == null || right === "";
  if (leftEmpty || rightEmpty) {
    if (leftEmpty && rightEmpty) return 0;
    return leftEmpty ? 1 : -1;
  }
  const cmp = typeof left === "number" && typeof right === "number"
    ? left - right
    : String(left).localeCompare(String(right), "ru", { sensitivity: "base", numeric: true });
  return dir === "asc" ? cmp : -cmp;
}
function sortedRows(rows, columns, sort) {
  if (!sort) return rows;
  const column = columns.find((item) => item.key === sort.key);
  if (!column || !column.sort) return rows;
  return rows.map((row, index) => ({ row, index })).sort((left, right) => {
    const cmp = compareSortValues(column.sort(left.row), column.sort(right.row), sort.dir);
    return cmp || left.index - right.index;
  }).map((item) => item.row);
}
function sortHead(label, active, dir, onClick, className = "") {
  const th = el("th", className);
  th.scope = "col";
  th.setAttribute("aria-sort", active ? (dir === "asc" ? "ascending" : "descending") : "none");
  const button = el("button", "sort");
  button.type = "button";
  const lines = String(label).split("\n");
  const mark = el("span", "sort-mark", active ? (dir === "asc" ? "↑" : "↓") : "");
  lines.forEach((line, index) => {
    if (index) button.append(el("br"));
    if (index === lines.length - 1) {
      const last = el("span", "sort-line", line);
      last.append(mark);
      button.append(last);
    } else {
      button.append(document.createTextNode(line));
    }
  });
  button.addEventListener("click", onClick);
  th.append(button);
  return th;
}
function rankingName(row, type) {
  if (type === "server") return state.serverNames[row.id] || row.name || row.id || "";
  return row.name || row.id || "";
}
function ranking(target, rows, type, options) {
  if (!rows.length) return empty(target);
  const showPeak = Boolean(options && options.peak);
  const remote = Boolean(options && options.remote);
  const columns = [
    { key: "name", label: "Название", sort: (row) => rankingName(row, type) },
    { key: "attempts", label: "Обращения", numeric: true, sort: (row) => row.attempts },
    { key: "checkouts", label: "Выдачи", numeric: true, sort: (row) => row.checkouts },
    { key: "denials", label: "Отказы", numeric: true, sort: (row) => row.denials },
    { key: "rate", label: "Доля отказов", numeric: true, sort: (row) => row.attempts ? row.denials / row.attempts : null },
    { key: "denied_users", label: "Затронутые\nпользователи", numeric: true, sort: (row) => row.denied_users },
    { key: "hold_seconds", label: "Удержание", numeric: true, sort: (row) => row.hold_seconds },
  ];
  if (showPeak) columns.push({ key: "observed_peak", label: "Пик", numeric: true, sort: (row) => row.observed_peak });
  const sort = remote
    ? { key: RANK_SORT_COLUMNS[$("rank-sort").value] || "attempts", dir: state.rankDir || "desc" }
    : (state.tableSort[target.id] || { key: "attempts", dir: "desc" });
  const ordered = remote ? rows : sortedRows(rows, columns, sort);
  const table = el("table");
  const head = el("thead");
  const headings = el("tr");
  columns.forEach((column) => {
    headings.append(sortHead(column.label, sort.key === column.key, sort.dir, () => {
      if (remote) {
        const apiSort = RANK_SORT_KEYS[column.key];
        const current = { key: RANK_SORT_COLUMNS[$("rank-sort").value] || "attempts", dir: state.rankDir || "desc" };
        const next = nextSort(current, column.key, column.numeric);
        $("rank-sort").value = apiSort;
        state.rankDir = next.dir;
        state.rankOffset = 0;
        loadRanking();
        return;
      }
      state.tableSort[target.id] = nextSort(state.tableSort[target.id] || { key: "attempts", dir: "desc" }, column.key, column.numeric);
      ranking(target, rows, type, options);
    }, column.key === "denied_users" ? "col-users" : ""));
  });
  head.append(headings);
  const body = el("tbody");
  for (const row of ordered) {
    const tr = el("tr");
    const name = el("td");
    const label = type === "server" ? state.serverNames[row.id] || row.name : row.name;
    if (type === "month") {
      name.textContent = row.name;
    } else {
      const button = el("button", "drill", label);
      button.type = "button";
      button.addEventListener("click", () => {
        const field = $(type);
        if (field && field.tagName === "SELECT" && !Array.from(field.options).some((option) => option.value === row.id)) {
          const option = el("option", "", button.textContent);
          option.value = row.id;
          if (type === "feature") option.title = row.description || featureDescription(row.id);
          field.append(option);
        }
        if (field) field.value = type === "user" ? row.name : row.id;
        if (type === "user") state.exactUser = row.id;
        loadAll();
      });
      name.append(type === "feature" ? featureTip(row.id || row.name, button) : button);
    }
    tr.append(
      name,
      el("td", "", format(row.attempts)),
      el("td", "", format(row.checkouts)),
      el("td", "", format(row.denials)),
      el("td", row.denials ? "rate" : "", row.attempts ? rate.format(row.denials / row.attempts) : "—"),
      el("td", "col-users", format(row.denied_users)),
      el("td", "", duration(row.hold_seconds))
    );
    if (showPeak) tr.append(el("td", "", format(row.observed_peak)));
    body.append(tr);
  }
  table.append(head, body);
  target.replaceChildren(table);
}
function tableFrom(target, rows, columns) {
  if (!rows.length) return empty(target);
  const prepared = columns.map((column, index) => ({
    ...column,
    key: column.key || ("col-" + index),
    sort: column.sort || ((row) => {
      const value = column.value(row);
      return value instanceof Node ? value.textContent : value;
    }),
  }));
  const sort = state.tableSort[target.id] || null;
  const ordered = sortedRows(rows, prepared, sort);
  const table = el("table");
  const head = el("thead");
  const hr = el("tr");
  prepared.forEach((column) => {
    hr.append(sortHead(column.label, Boolean(sort && sort.key === column.key), sort ? sort.dir : "desc", () => {
      state.tableSort[target.id] = nextSort(state.tableSort[target.id], column.key, column.numeric);
      tableFrom(target, rows, columns);
    }));
  });
  head.append(hr);
  const body = el("tbody");
  ordered.forEach((row) => {
    const tr = el("tr");
    prepared.forEach((column) => {
      const td = el("td");
      fillCell(td, column.value(row));
      tr.append(td);
    });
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
  const limits = report.ranking_limits || {};
  if (limits.servers) $("servers-limit").textContent = limits.servers.note + " " + (limits.hold_note || "");
  if (limits.features) $("features-limit").textContent = limits.features.note + " Наведите на имя фичи, чтобы увидеть описание функционала. " + (limits.hold_note || "");
  if (limits.users) $("users-limit").textContent = limits.users.note + " " + (limits.hold_note || "");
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
    { key: "label", label: "Класс", value: (row) => row.label, sort: (row) => row.label },
    { key: "events", label: "События", numeric: true, value: (row) => format(row.events), sort: (row) => row.events },
    { key: "share_of_denials", label: "Доля отказов", numeric: true, value: (row) => rate.format(row.share_of_denials || 0), sort: (row) => row.share_of_denials },
    { key: "share_of_attempts", label: "Доля обращений", numeric: true, value: (row) => rate.format(row.share_of_attempts || 0), sort: (row) => row.share_of_attempts },
    { key: "users", label: "Пользователи", numeric: true, value: (row) => format(row.users), sort: (row) => row.users },
    { key: "servers", label: "Серверы", numeric: true, value: (row) => format(row.servers), sort: (row) => row.servers },
    { key: "features", label: "Фичи", numeric: true, value: (row) => format(row.features), sort: (row) => row.features },
    { key: "change", label: "Изменение", value: (row) => row.change_note || "—", sort: (row) => row.change_note || "" },
  ]);
  $("denial-class-note").textContent = (report.class_sum_matches ? "Сумма классов совпадает с DENIED: " : "Сумма классов расходится с DENIED: ")
    + format(report.class_sum) + " из " + format(report.denials) + ". " + ((report.ambiguous && report.ambiguous.note) || "");
  tableFrom($("denial-class-trend"), (report.classes || []).filter((row) => row.peak_day), [
    { key: "label", label: "Класс", value: (row) => row.label, sort: (row) => row.label },
    { key: "peak_day", label: "Пиковый день", value: (row) => dateLabel(row.peak_day), sort: (row) => row.peak_day },
    { key: "peak_events", label: "Отказы в пике", numeric: true, value: (row) => format(row.peak_events), sort: (row) => row.peak_events },
    { key: "days", label: "Дней с отказами", numeric: true, value: (row) => format((row.trend || []).length), sort: (row) => (row.trend || []).length },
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
    { key: "feature", label: "Фича", value: (row) => featureTip(row.feature), sort: (row) => row.feature },
    { key: "code", label: "Код", value: (row) => row.code || "—", sort: (row) => row.code || "" },
    { key: "reason", label: "Причина", value: (row) => row.reason || row.label || "—", sort: (row) => row.reason || row.label || "" },
    { key: "events", label: "События", numeric: true, value: (row) => format(row.events), sort: (row) => row.events },
    { key: "users", label: "Пользователи", numeric: true, value: (row) => format(row.users), sort: (row) => row.users },
    { key: "link", label: "Связь", value: (row) => row.link || "—", sort: (row) => row.link || "" },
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
    { key: "server", label: "Сервер", value: (row) => row.server_id, sort: (row) => row.server_id },
    { key: "feature", label: "Фича", value: (row) => featureTip(row.feature), sort: (row) => row.feature },
    { key: "denials", label: "Отказы", numeric: true, value: (row) => format(row.denials), sort: (row) => row.denials },
    { key: "rate", label: "Доля", numeric: true, value: (row) => rate.format(row.denial_rate || 0), sort: (row) => row.denial_rate },
    { key: "classes", label: "Классы", value: (row) => (row.classes || []).map((item) => item.label + " " + rate.format(item.share || 0)).join(", ") || "—", sort: (row) => (row.classes || []).map((item) => item.label).join(", ") },
    { key: "occupancy", label: "Занятость при отказе", numeric: true, value: (row) => row.occupancy_at_denial_median == null ? "—" : format(row.occupancy_at_denial_median), sort: (row) => row.occupancy_at_denial_median },
    { key: "users", label: "Пользователи", numeric: true, value: (row) => format(row.denied_users), sort: (row) => row.denied_users },
    { key: "peak", label: "Пик", numeric: true, value: (row) => format(row.observed_peak) + (row.peak_hour == null ? "" : " · " + String(row.peak_hour).padStart(2, "0") + ":00"), sort: (row) => row.observed_peak },
    { key: "intervals", label: "Пиковые интервалы", numeric: true, value: (row) => format(row.peak_interval_count), sort: (row) => row.peak_interval_count },
    { key: "recurrence", label: "Повторяемость", numeric: true, value: (row) => format(row.recurrence_days) + " дн. · " + rate.format(row.recurrence_share || 0), sort: (row) => row.recurrence_days },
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
    { key: "ts", label: "Время МСК", value: (row) => row.ts_msk || "—", sort: (row) => row.ts_msk || "" },
    { key: "server", label: "Сервер", value: (row) => row.server_id, sort: (row) => row.server_id },
    { key: "feature", label: "Фича", value: (row) => featureTip(row.feature), sort: (row) => row.feature },
    { key: "user", label: "Пользователь", value: (row) => (row.username || "—") + "@" + (row.client_host || "—"), sort: (row) => (row.username || "") + "@" + (row.client_host || "") },
    { key: "code", label: "Код", value: (row) => row.error_code || "—", sort: (row) => row.error_code || "" },
    { key: "reason", label: "Текст", value: (row) => row.reason_ru || row.reason || "—", sort: (row) => row.reason_ru || row.reason || "" },
    { key: "source", label: "Источник", numeric: true, value: (row) => "стр. " + row.line_no + "/" + row.record_no, sort: (row) => (row.line_no || 0) * 1000 + (row.record_no || 0) },
  ]);
}
function lifecycleQuery() {
  const query = params();
  query.set("long_hold_hours", $("long-hold-hours").value || "8");
  query.set("work_start", $("work-start").value || "9");
  query.set("work_end", $("work-end").value || "18");
  query.set("night_start", $("night-start").value || "23");
  return query.toString();
}
function holdRankTable(target, rows, type) {
  tableFrom(target, rows || [], [
    { key: "name", label: "Название", value: (row) => type === "feature" ? featureTip(row.id || row.name) : (row.name || row.id), sort: (row) => row.name || row.id },
    { key: "long", label: "Долгие", numeric: true, value: (row) => format(row.long_holds), sort: (row) => row.long_holds },
    { key: "unclosed", label: "Незакрытые", numeric: true, value: (row) => format(row.unclosed), sort: (row) => row.unclosed },
    { key: "sessions", label: "Сеансы", numeric: true, value: (row) => format(row.sessions), sort: (row) => row.sessions },
  ]);
}
function renderLifecycle(report) {
  state.lifecycle = report;
  const settings = report.settings || {};
  if (settings.long_hold_hours != null) $("long-hold-hours").value = settings.long_hold_hours;
  if (settings.work_start != null) $("work-start").value = settings.work_start;
  if (settings.work_end != null) $("work-end").value = settings.work_end;
  if (settings.night_start != null) $("night-start").value = settings.night_start;
  $("life-metrics").replaceChildren(
    metric("OUT", format(report.events.checkouts), "События выдачи за период"),
    metric("IN", format(report.events.checkins), "События возврата за период"),
    metric("Закрытые сеансы", format(report.sessions.closed), "Связанные возвраты"),
    metric("Прерванные", format(report.sessions.interrupted), "Перезапуск: " + format(report.restarts)),
    metric("Открытые", format(report.sessions.open), "Наблюдение продолжается"),
    metric("Неподтверждённые", format(report.sessions.unconfirmed), "Журнал не подтверждает активный сеанс"),
    metric("Бесхозные IN", format(report.orphan_checkins), "Возврат без выдачи"),
    metric("Частичные возвраты", format(report.partial_returns), "Выдача разделена возвратом"),
    metric("До начала периода", format(report.started_before_period), "Сеансы, начатые раньше окна"),
    metric("Медиана", duration(report.sessions.median_seconds), "P90 " + duration(report.sessions.p90_seconds) + " · P95 " + duration(report.sessions.p95_seconds))
  );
  const cohort = report.cohort || {};
  $("cohort-note").textContent = report.cohort_note || "";
  $("life-cohort").replaceChildren(
    metric("Когорта выдач", format(cohort.started), "Сеансы, начатые в периоде"),
    metric("Возвращены", format(cohort.returned), "Включая IN после границы периода"),
    metric("IN после периода", format(cohort.returned_after_period), "Наблюдение продолжено за границей"),
    metric("Незавершённое наблюдение", format(cohort.incomplete), "Нет подтверждённого IN"),
    metric("Доля возврата", cohort.return_rate == null ? "—" : rate.format(cohort.return_rate), "Возвращены / когорта")
  );
  $("life-end-note").textContent = report.end_note || "";
  $("life-duration-metrics").replaceChildren(
    metric("Лицензие-часы", format(report.sessions.license_hours), "Обрезаны границами периода"),
    metric("Доля долгих", report.sessions.long_hold_share == null ? "—" : rate.format(report.sessions.long_hold_share), "Порог " + format(settings.long_hold_hours) + " ч"),
    metric("Пик занятости", format(report.sessions.peak_concurrent), report.sessions.peak_at ? "В " + report.sessions.peak_at : "Нижняя граница, не размер пула")
  );
  renderBars($("life-duration"), report.sessions.duration || [], (row) => row.label);
  tableFrom($("life-servers"), report.servers || [], [
    { key: "server", label: "Сервер", value: (row) => row.server_id, sort: (row) => row.server_id },
    { key: "file", label: "Источник", value: (row) => row.source_file || "—", sort: (row) => row.source_file || "" },
    { key: "outs", label: "OUT", numeric: true, value: (row) => format(row.outs), sort: (row) => row.outs },
    { key: "inns", label: "IN", numeric: true, value: (row) => format(row.inns), sort: (row) => row.inns },
    { key: "ratio", label: "IN/OUT", numeric: true, value: (row) => row.in_out_ratio == null ? "—" : rate.format(row.in_out_ratio), sort: (row) => row.in_out_ratio },
    { key: "interrupted", label: "Прерывания", numeric: true, value: (row) => format(row.interrupted), sort: (row) => row.interrupted },
    { key: "coverage", label: "Покрытие", value: (row) => dateLabel(row.first_msk) + " — " + dateLabel(row.last_msk) + " · " + format(row.coverage_days) + " дн.", sort: (row) => row.coverage_days },
    { key: "quality", label: "Качество", value: (row) => row.quality, sort: (row) => row.quality },
    { key: "hold", label: "Выводы о длительности", value: (row) => row.hold_conclusions_allowed ? "допустимы" : "ограничены", sort: (row) => row.hold_conclusions_allowed ? 1 : 0 },
    { key: "note", label: "Пояснение", value: (row) => row.note || "—", sort: (row) => row.note || "" },
  ]);
  $("life-quality-note").textContent = report.quality_note || "OUT/IN, покрытие и допустимость выводов о длительности";
  const off = report.offhours || {};
  $("life-offhours").replaceChildren(
    metric("Выходные выдачи", format(off.weekend_checkouts), "Суббота и воскресенье, МСК"),
    metric("Вечерние выдачи", format(off.evening_checkouts), format(off.work_end) + ":00–" + format(off.night_start) + ":00"),
    metric("Ночные выдачи", format(off.night_checkouts), format(off.night_start) + ":00–" + format(off.work_start) + ":00"),
    metric("Вне рабочего времени", format(off.outside_work_checkouts), "Окно " + format(off.work_start) + ":00–" + format(off.work_end) + ":00"),
    metric("Длительные удержания", format((report.sessions || {}).long_holds), "Порог " + format(settings.long_hold_hours) + " ч"),
    metric("P90", duration((report.sessions || {}).p90_seconds), "Закрытые сеансы периода")
  );
  const ranks = report.hold_rankings || {};
  holdRankTable($("hold-servers"), ranks.servers, "server");
  holdRankTable($("hold-features"), ranks.features, "feature");
  holdRankTable($("hold-users"), ranks.users, "user");
  tableFrom($("holders"), report.holders || [], [
    { key: "server", label: "Сервер", value: (row) => row.server_id, sort: (row) => row.server_id },
    { key: "feature", label: "Фича", value: (row) => featureTip(row.feature), sort: (row) => row.feature },
    { key: "user", label: "Пользователь", value: (row) => row.username || "—", sort: (row) => row.username || "" },
    { key: "status", label: "Статус", value: (row) => row.status + (row.incomplete_observation ? " · неполное наблюдение" : ""), sort: (row) => row.status + (row.incomplete_observation ? " · неполное наблюдение" : "") },
    { key: "duration", label: "Длительность", numeric: true, value: (row) => duration(row.duration_sec), sort: (row) => row.duration_sec },
    { key: "end", label: "Окончание", value: (row) => row.end_rule || "—", sort: (row) => row.end_rule || "" },
  ]);
  const invariants = report.invariants || {};
  $("life-invariant-note").textContent = (invariants.ok ? "Инварианты выполнены. " : "Есть расхождения. ") + (invariants.note || "");
  tableFrom($("life-invariants"), report.invariant_pairs || [], [
    { key: "server", label: "Сервер", value: (row) => row.server_id, sort: (row) => row.server_id },
    { key: "feature", label: "Фича", value: (row) => featureTip(row.feature), sort: (row) => row.feature },
    { key: "sessions", label: "Сеансы", numeric: true, value: (row) => format(row.sessions), sort: (row) => row.sessions },
    { key: "closed", label: "Закрытые", numeric: true, value: (row) => format(row.closed), sort: (row) => row.closed },
    { key: "open", label: "Открытые", numeric: true, value: (row) => format(row.open), sort: (row) => row.open },
    { key: "interrupted", label: "Прерванные", numeric: true, value: (row) => format(row.interrupted), sort: (row) => row.interrupted },
    { key: "hours", label: "Лицензие-часы", numeric: true, value: (row) => format(row.license_hours), sort: (row) => row.license_hours },
    { key: "ok", label: "Инвариант", value: (row) => row.ok ? "выполнен" : "расхождение", sort: (row) => row.ok ? 1 : 0 },
  ]);
}
function renderPools(report) {
  state.pools = report;
  tableFrom($("pools-table"), report.pools || [], [
    { key: "server", label: "Сервер", value: (row) => row.server_id, sort: (row) => row.server_id },
    { key: "feature", label: "Фича", value: (row) => featureTip(row.feature), sort: (row) => row.feature },
    { key: "attempts", label: "Спрос", numeric: true, value: (row) => format(row.attempts), sort: (row) => row.attempts },
    { key: "capacity_denials", label: "Отказы ёмкости", numeric: true, value: (row) => format(row.capacity_denials), sort: (row) => row.capacity_denials },
    { key: "retries", label: "Повторы", numeric: true, value: (row) => format(row.retry_events), sort: (row) => row.retry_events },
    { key: "reserved", label: "Резерв", numeric: true, value: (row) => format(row.reserved_denials), sort: (row) => row.reserved_denials },
    { key: "peak", label: "Пик", numeric: true, value: (row) => format(row.observed_peak), sort: (row) => row.observed_peak },
    { key: "high", label: "Высокая занятость", numeric: true, value: (row) => rate.format(row.high_occupancy_share || 0), sort: (row) => row.high_occupancy_share },
    { key: "per_day", label: "Отказы/день", numeric: true, value: (row) => format(row.capacity_denial_per_day), sort: (row) => row.capacity_denial_per_day },
    { key: "long", label: "Долгие", numeric: true, value: (row) => format(row.long_holds), sort: (row) => row.long_holds },
    { key: "release", label: "Освобождение", numeric: true, value: (row) => duration(row.median_release_seconds), sort: (row) => row.median_release_seconds },
    { key: "capacity", label: "Ёмкость", numeric: true, value: (row) => row.capacity_known ? String(row.confirmed_capacity) : "неизвестна", sort: (row) => row.capacity_known ? row.confirmed_capacity : null },
    { key: "status", label: "Статус", value: (row) => row.problem_status === "confirmed" ? "подтверждено" : "гипотеза", sort: (row) => row.problem_status === "confirmed" ? "подтверждено" : "гипотеза" },
    { key: "assessment", label: "Оценка", value: (row) => row.assessment_ru, sort: (row) => row.assessment_ru },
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
    { key: "feature", label: "Фича", value: (row) => featureTip(row.feature), sort: (row) => row.feature },
    { key: "server", label: "Сервер", value: (row) => row.server_id, sort: (row) => row.server_id },
    { key: "attempts", label: "Спрос", numeric: true, value: (row) => format(row.attempts), sort: (row) => row.attempts },
    { key: "capacity_denials", label: "Отказы ёмкости", numeric: true, value: (row) => format(row.capacity_denials), sort: (row) => row.capacity_denials },
    { key: "peak", label: "Пик", numeric: true, value: (row) => format(row.observed_peak), sort: (row) => row.observed_peak },
    { key: "capacity", label: "Ёмкость", numeric: true, value: (row) => row.capacity_known ? String(row.confirmed_capacity) : "неизвестна", sort: (row) => row.capacity_known ? row.confirmed_capacity : null },
    { key: "assessment", label: "Оценка", value: (row) => row.assessment_ru, sort: (row) => row.assessment_ru },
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
    ? "Показан ранее сформированный отчёт. Данные, фильтры или версия анализа изменились; сформируйте его заново."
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
    return "Отчёт предыдущего формата. Сформируйте новый анализ.";
  };
  [["summary", "Резюме"], ["denials", "Причины отказов"], ["pools", "Пулы"], ["lifecycle", "Возвраты"], ["management", "Управление"], ["confidence", "Достоверность"]].forEach(([key, title]) => {
    wrap.append(el("h3", "", title));
    textOf(body[key]).split("\n").filter(Boolean).forEach((line) => wrap.append(el("p", "", line)));
  });
  wrap.append(el("h3", "", "Рекомендации"));
  (body.recommendations || []).forEach((item) => {
    const target = [item.server, item.feature].filter(Boolean).join(" / ") || "Все источники";
    const klass = item.reason_class ? " · " + item.reason_class : "";
    const status = item.confirmed ? "подтверждена" : "требует проверки";
    wrap.append(el("h4", "", target + " · " + (item.priority === "high" ? "Высокий приоритет" : "Средний приоритет") + klass + " · " + status), el("p", "", item.action || ""));
    for (const [key,label] of [["expected_effect","Ожидаемый эффект"],["applicability","Условия"],["metric","Контроль"]]) {
      if (item[key]) wrap.append(el("p", "quiet", label + ": " + item[key]));
    }
    if (item.fact_ids?.length) wrap.append(el("p", "quiet", "Факты: " + item.fact_ids.join(", ")));
    if (item.verification_actions?.length) wrap.append(el("p", "quiet", "Проверочные действия: " + item.verification_actions.join("; ")));
    if (item.constraints?.length) wrap.append(el("p", "quiet", "Ограничения: " + item.constraints.join("; ")));
  });
  if (report.result?.quality) {
    const quality = report.result.quality;
    wrap.append(el("p", "quiet", "Проверка рекомендаций: " + (quality.complete ? "поля и ограничения соблюдены" : "есть замечания")
      + ". Неподтверждённых: " + (quality.unconfirmed ?? "—")
      + ". Проверочные действия: " + (quality.verification_marked ? "указаны" : "неполные") + "."));
  }
  wrap.append(el("h3", "", "План действий"));
  for (const [key,label] of [["days_7","7 дней"],["days_30","30 дней"],["days_90","90 дней"],["roles","Ответственные роли"]]) {
    const values = body.action_plan?.[key];
    if (Array.isArray(values)) {
      wrap.append(el("h4", "", label));
      for (const value of values) if (typeof value === "string") wrap.append(el("p", "", value));
    }
  }
  wrap.append(el("h3", "", "Гипотезы LLM для проверки"));
  if (!body.hypotheses?.length) wrap.append(el("p", "quiet", "Дополнительные гипотезы, прошедшие проверку ссылок на факты, отсутствуют."));
  for (const item of body.hypotheses || []) {
    wrap.append(el("p", "", item.text), el("p", "quiet", "Факты: " + item.fact_ids.join(", ")));
  }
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
  query.set("dir", state.rankDir || "desc");
  query.set("limit", "50");
  query.set("offset", String(state.rankOffset || 0));
  const payload = await requestJson("/api/analytics/ranking?" + query.toString(), signal);
  if (payload.dir) state.rankDir = payload.dir;
  ranking($("rank-full"), payload.rows || [], $("rank-kind").value === "users" ? "user" : ($("rank-kind").value === "servers" ? "server" : "feature"), { peak: true, remote: true });
  const total = payload.total || 0;
  const offset = payload.offset || 0;
  state.rankTotal = total;
  $("rank-page").textContent = total ? (offset + 1) + "–" + Math.min(offset + (payload.limit || 50), total) + " из " + format(total) : "Нет строк";
  $("rank-note").textContent = [payload.limit_note, payload.hold_note, payload.peak_note].filter(Boolean).join(" ");
  const exportQuery = params();
  exportQuery.set("kind", $("rank-kind").value);
  exportQuery.set("sort", $("rank-sort").value);
  exportQuery.set("dir", state.rankDir || "desc");
  $("rank-export").href = "/api/analytics/ranking.csv?" + exportQuery.toString();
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
  const rankExport = params();
  rankExport.set("kind", $("rank-kind").value);
  rankExport.set("sort", $("rank-sort").value);
  rankExport.set("dir", state.rankDir || "desc");
  $("rank-export").href = "/api/analytics/ranking.csv?" + rankExport.toString();
  $("status-line").textContent = "Загрузка блоков отчёта…";
  const jobs = [
    requestJson("/api/analytics?" + query, controller.signal).then(renderOverview).catch((error) => { if (error.name !== "AbortError") blockError($("metrics"), error); }),
    requestJson("/api/analytics/denials?" + query, controller.signal).then(renderDenials).catch((error) => { if (error.name !== "AbortError") blockError($("denial-classes"), error); }),
    loadEvents(controller.signal).catch((error) => { if (error.name !== "AbortError") blockError($("denial-events"), error); }),
    requestJson("/api/analytics/lifecycle?" + lifecycleQuery(), controller.signal).then(renderLifecycle).catch((error) => { if (error.name !== "AbortError") blockError($("life-metrics"), error); }),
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
    Array.from($("feature").options).forEach((option) => {
      if (option.value) option.title = (meta.feature_descriptions || {})[option.value] || featureDescription(option.value);
    });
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
$("life-apply").addEventListener("click", () => {
  requestJson("/api/analytics/lifecycle?" + lifecycleQuery()).then(renderLifecycle).catch((error) => blockError($("life-metrics"), error));
});
$("rank-kind").addEventListener("change", () => { state.rankOffset = 0; loadRanking(); });
$("rank-sort").addEventListener("change", () => { state.rankDir = $("rank-sort").value === "name" ? "asc" : "desc"; state.rankOffset = 0; loadRanking(); });
$("rank-prev").addEventListener("click", () => { state.rankOffset = Math.max(0, state.rankOffset - 50); loadRanking(); });
$("rank-next").addEventListener("click", () => {
  if (state.rankOffset + 50 < (state.rankTotal || 0)) state.rankOffset += 50;
  loadRanking();
});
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
