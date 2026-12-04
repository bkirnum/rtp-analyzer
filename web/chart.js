// Canvas charts for the static page. No runtime dependencies.
//
// mountChart(host, model) draws model.plots, or model.modes[].plots when a
// chart has more than one view. A plot is:
//   { xLabel, yLabel, series: [{ name, color, kind, dash, points }], guides, bands }
// kind is "line" (default), "markers", or "stems". guides are
// { type: "identity" } (y = x), { type: "horizontal", y }, or { type: "vertical", x }.
// bands are { x0, x1, color, swatch, label }, drawn as a shaded time window.
// color is the fill. swatch is the legend chip, and color is used if swatch
// is omitted.
// Points are { x, y, note }. A plain wheel scrolls the page. Click a chart
// to make it active, then pinch or the wheel zooms and Shift or a sideways
// wheel pans. Drag across the plot zooms to that time range. Double-click
// resets. model.focus { x0, x1 } opens the chart already zoomed to that span.
// model.onReset runs when the user fits the data again. model.onViewChange
// runs when a zoom, pan, or drag-select leaves that focus.
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.RtpChart = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  function padDomain(min, max) {
    if (!Number.isFinite(min) || !Number.isFinite(max)) return [0, 1];
    if (min === max) {
      const pad = Math.abs(min) > 1 ? Math.abs(min) * 0.08 : 0.5;
      return [min - pad, max + pad];
    }
    const pad = (max - min) * 0.06;
    return [min - pad, max + pad];
  }

  function niceStep(span, count) {
    if (!(span > 0) || !(count > 0)) return 1;
    const raw = span / count;
    const pow = Math.pow(10, Math.floor(Math.log10(raw)));
    const fraction = raw / pow;
    const nice = fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10;
    return nice * pow;
  }

  function zoomRange(min, max, anchor, factor) {
    const span = max - min;
    if (!(span > 0) || !(factor > 0) || !Number.isFinite(anchor)) return [min, max];
    const next = Math.max(span * factor, 1e-9);
    const ratio = (anchor - min) / span;
    const start = anchor - next * ratio;
    return [start, start + next];
  }

  // Pixel-mode wheel deltas stay as they are. Line and page modes are
  // converted so a mouse-wheel notch stays in the same range as a trackpad.
  const WHEEL_ZOOM_K = 0.002;
  const WHEEL_ZOOM_LIMIT = 0.1;
  const WHEEL_LINE_PX = 40;
  const WHEEL_PAGE_PX = 800;
  const DRAG_SELECT_MIN_PX = 5;
  const PAN_FRACTION_LIMIT = 0.1;

  function clamp(value, lo, hi) {
    return Math.min(hi, Math.max(lo, value));
  }

  function normalizeWheelDelta(delta, deltaMode) {
    const value = Number(delta) || 0;
    if (deltaMode === 1) return value * WHEEL_LINE_PX;
    if (deltaMode === 2) return value * WHEEL_PAGE_PX;
    return value;
  }

  // Span multiplier. Wheel down (positive deltaY) widens the range. The
  // matching magnification is exp(-pixels * k). One event changes the span
  // by at most ±10%.
  function wheelSpanFactor(deltaY, deltaMode) {
    const pixels = normalizeWheelDelta(deltaY, deltaMode);
    if (!Number.isFinite(pixels) || pixels === 0) return 1;
    const factor = Math.exp(pixels * WHEEL_ZOOM_K);
    if (!Number.isFinite(factor)) return pixels > 0 ? 1 + WHEEL_ZOOM_LIMIT : 1 - WHEEL_ZOOM_LIMIT;
    return clamp(factor, 1 - WHEEL_ZOOM_LIMIT, 1 + WHEEL_ZOOM_LIMIT);
  }

  function wheelZoomMagnification(deltaY, deltaMode) {
    return 1 / wheelSpanFactor(deltaY, deltaMode);
  }

  function touchPinchFactor(previousDistance, nextDistance) {
    if (!(previousDistance > 0) || !(nextDistance > 0)) return 1;
    return clamp(previousDistance / nextDistance, 1 - WHEEL_ZOOM_LIMIT, 1 + WHEEL_ZOOM_LIMIT);
  }

  function gestureSpanFactor(lastScale, scale) {
    if (!(lastScale > 0) || !(scale > 0)) return 1;
    return clamp(lastScale / scale, 1 - WHEEL_ZOOM_LIMIT, 1 + WHEEL_ZOOM_LIMIT);
  }

  function panFraction(delta, deltaMode, sizePx) {
    if (!(sizePx > 0)) return 0;
    const pixels = normalizeWheelDelta(delta, deltaMode);
    if (!Number.isFinite(pixels)) return 0;
    return clamp(pixels / sizePx, -PAN_FRACTION_LIMIT, PAN_FRACTION_LIMIT);
  }

  function panRange(min, max, fraction) {
    const span = max - min;
    if (!(span > 0) || !Number.isFinite(fraction) || fraction === 0) return [min, max];
    const shift = span * fraction;
    return [min + shift, max + shift];
  }

  function selectionRange(x0px, x1px, viewX0, viewX1, plotLeft, plotRight) {
    const width = plotRight - plotLeft;
    if (!(width > 0) || !(viewX1 > viewX0)) return null;
    const start = clamp(x0px, plotLeft, plotRight);
    const end = clamp(x1px, plotLeft, plotRight);
    if (Math.abs(end - start) < DRAG_SELECT_MIN_PX) return null;
    const span = viewX1 - viewX0;
    const a = viewX0 + ((start - plotLeft) / width) * span;
    const b = viewX0 + ((end - plotLeft) / width) * span;
    const lo = Math.min(a, b);
    const hi = Math.max(a, b);
    if (!(hi > lo)) return null;
    return { x0: lo, x1: hi };
  }

  function createGestureState() {
    return { active: false, pointer: null, gestureScale: 1, safariGesture: false };
  }

  function routeWheel(input) {
    const source = input || {};
    const pinch = !!source.ctrlKey;
    const active = !!source.active;
    if (source.pointerDown) {
      return { action: "none", preventDefault: true, zoom: false, pan: false };
    }
    if (!active && !pinch) {
      return { action: "scroll", preventDefault: false, zoom: false, pan: false };
    }
    // A pinch over an inactive chart must not zoom it. Cancelling the event
    // also keeps the browser from zooming the whole page.
    if (!active && pinch) {
      return { action: "ignore", preventDefault: true, zoom: false, pan: false };
    }
    if (pinch && source.gesturePinch) {
      return { action: "ignore", preventDefault: true, zoom: false, pan: false };
    }
    const deltaMode = source.deltaMode || 0;
    const deltaX = normalizeWheelDelta(source.deltaX, deltaMode);
    const deltaY = normalizeWheelDelta(source.deltaY, deltaMode);
    const horizontal = !pinch && !source.shiftKey && Math.abs(deltaX) > Math.abs(deltaY) && deltaX !== 0;
    if (!pinch && (source.shiftKey || horizontal)) {
      return {
        action: "pan",
        preventDefault: true,
        zoom: false,
        pan: true,
        panPixelsX: source.shiftKey || horizontal ? deltaX : 0,
        panPixelsY: source.shiftKey ? deltaY : 0,
      };
    }
    return {
      action: "zoom",
      preventDefault: true,
      zoom: true,
      pan: false,
      factor: wheelSpanFactor(source.deltaY, deltaMode),
    };
  }

  function routeSafariGesture(input) {
    const source = input || {};
    if (!source.active) {
      return { action: "ignore", preventDefault: true, zoom: false };
    }
    if (source.type !== "gesturechange") {
      return { action: "gesture", preventDefault: true, zoom: false };
    }
    return {
      action: "zoom",
      preventDefault: true,
      zoom: true,
      factor: gestureSpanFactor(source.lastScale, source.scale),
    };
  }

  function routeTouch(input) {
    const source = input || {};
    const count = source.touchCount || 0;
    if (!source.active || count < 2) {
      return { action: "scroll", preventDefault: false, zoom: false };
    }
    if (source.phase === "move") {
      return { action: "pinch", preventDefault: true, zoom: true };
    }
    return { action: "pinch-start", preventDefault: true, zoom: false };
  }

  function reduceGesture(state, event) {
    const current = state || createGestureState();
    const kind = event && event.kind;
    function next(patch, effect) {
      return {
        state: {
          active: patch.active != null ? patch.active : current.active,
          pointer: patch.pointer !== undefined ? patch.pointer : current.pointer,
          gestureScale: patch.gestureScale != null ? patch.gestureScale : current.gestureScale,
          safariGesture: patch.safariGesture != null ? patch.safariGesture : current.safariGesture,
        },
        effect: effect,
      };
    }
    if (kind === "activate") {
      if (current.active) return next({}, { action: "none" });
      return next({ active: true }, { action: "activate" });
    }
    if (kind === "escape" || kind === "outside" || kind === "obscured" || kind === "release") {
      if (!current.active && !current.pointer && !current.safariGesture) return next({}, { action: "none" });
      return next(
        { active: false, pointer: null, gestureScale: 1, safariGesture: false },
        { action: "release", reason: kind },
      );
    }
    if (kind === "wheel") {
      const pinch = !!event.ctrlKey;
      return next(pinch ? {} : { safariGesture: false }, routeWheel({
        active: current.active,
        pointerDown: !!current.pointer,
        ctrlKey: event.ctrlKey,
        shiftKey: event.shiftKey,
        deltaX: event.deltaX,
        deltaY: event.deltaY,
        deltaMode: event.deltaMode,
        gesturePinch: !!(current.safariGesture && pinch),
      }));
    }
    if (kind === "safari-gesture") {
      if (event.type === "gestureend") {
        return next(
          { gestureScale: 1, safariGesture: false },
          routeSafariGesture({ active: current.active, type: event.type, scale: event.scale, lastScale: current.gestureScale }),
        );
      }
      const scale = event.scale > 0 ? event.scale : current.gestureScale || 1;
      const started = event.type === "gesturestart" ? scale : current.gestureScale;
      return next(
        { gestureScale: event.type === "gesturechange" ? scale : started, safariGesture: true },
        routeSafariGesture({
          active: current.active,
          type: event.type,
          scale: scale,
          lastScale: event.type === "gesturestart" ? scale : current.gestureScale || 1,
        }),
      );
    }
    if (kind === "touch") {
      return next({}, routeTouch({ active: current.active, touchCount: event.touchCount, phase: event.phase }));
    }
    if (kind === "pointerdown") {
      if (event.button != null && event.button !== 0) return next({}, { action: "none" });
      return next({
        pointer: {
          x: event.x,
          y: event.y,
          originX: event.x,
          originY: event.y,
          pointerType: event.pointerType || "mouse",
          dragging: false,
          cancelled: false,
        },
      }, { action: "none" });
    }
    if (kind === "pointermove") {
      if (!current.pointer) return next({}, { action: "hover" });
      const pointer = current.pointer;
      if (pointer.cancelled) return next({}, { action: "none" });
      const dx = event.x - pointer.originX;
      const dy = event.y - pointer.originY;
      if (!pointer.dragging) {
        const adx = Math.abs(dx);
        const ady = Math.abs(dy);
        if (adx < DRAG_SELECT_MIN_PX) {
          if (pointer.pointerType === "touch" && ady >= DRAG_SELECT_MIN_PX && ady > adx) {
            return next({ pointer: Object.assign({}, pointer, { x: event.x, y: event.y, cancelled: true }) }, { action: "none" });
          }
          return next({ pointer: Object.assign({}, pointer, { x: event.x, y: event.y }) }, { action: "none" });
        }
        return next(
          { active: true, pointer: Object.assign({}, pointer, { x: event.x, y: event.y, dragging: true }) },
          { action: "select-move", x0: pointer.originX, x1: event.x },
        );
      }
      return next(
        { pointer: Object.assign({}, pointer, { x: event.x, y: event.y }) },
        { action: "select-move", x0: pointer.originX, x1: event.x },
      );
    }
    if (kind === "pointerup") {
      if (!current.pointer) return next({}, { action: "none" });
      const pointer = current.pointer;
      const x1 = event.x != null ? event.x : pointer.x;
      if (pointer.cancelled) return next({ pointer: null }, { action: "none" });
      if (!pointer.dragging) {
        const moved = Math.hypot(x1 - pointer.originX, (event.y != null ? event.y : pointer.y) - pointer.originY);
        if (moved >= DRAG_SELECT_MIN_PX) return next({ pointer: null }, { action: "none" });
        return next({ active: true, pointer: null }, { action: "activate", zoom: false });
      }
      return next(
        { active: true, pointer: null },
        { action: "select-commit", zoom: true, x0px: pointer.originX, x1px: x1 },
      );
    }
    if (kind === "pointercancel") {
      if (!current.pointer) return next({}, { action: "none" });
      return next({ pointer: null }, { action: "none" });
    }
    return next({}, { action: "none" });
  }

  function nearestIndex(points, x) {
    if (!points || !points.length) return -1;
    let lo = 0;
    let hi = points.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (points[mid].x < x) lo = mid + 1;
      else hi = mid;
    }
    if (lo > 0 && Math.abs(points[lo - 1].x - x) <= Math.abs(points[lo].x - x)) return lo - 1;
    return lo;
  }

  function ticks(min, max, count) {
    const step = niceStep(max - min, count);
    if (!(step > 0)) return [min];
    const start = Math.ceil((min - step * 1e-8) / step) * step;
    const out = [];
    for (let i = 0; i < 16; i++) {
      const value = start + i * step;
      if (value > max + step * 1e-6) break;
      if (value >= min - step * 1e-6) out.push(value);
    }
    return out.length ? out : [min, max];
  }

  function formatTick(value) {
    if (!Number.isFinite(value)) return "";
    const abs = Math.abs(value);
    if (abs !== 0 && (abs < 0.001 || abs >= 10000)) return value.toExponential(0);
    if (abs >= 100) return String(Math.round(value));
    if (abs >= 10) return value.toFixed(1);
    if (abs >= 1) return value.toFixed(2);
    return value.toFixed(3);
  }

  function formatReadout(value) {
    if (!Number.isFinite(value)) return "";
    const abs = Math.abs(value);
    if (abs !== 0 && abs < 0.0001) return value.toExponential(2);
    if (abs >= 100) return value.toFixed(2);
    return value.toFixed(3);
  }

  function extent(points, pick) {
    let min = Infinity;
    let max = -Infinity;
    for (let i = 0; i < points.length; i++) {
      const value = pick(points[i]);
      if (!Number.isFinite(value)) continue;
      if (value < min) min = value;
      if (value > max) max = value;
    }
    return [min, max];
  }

  function mountChart(host, model) {
    host.replaceChildren();
    const card = document.createElement("div");
    card.className = "chart-card";
    const toolbar = document.createElement("div");
    toolbar.className = "chart-toolbar";
    const summary = document.createElement("p");
    summary.className = "chart-summary";
    summary.textContent = (model && model.summary) || "";
    const reset = document.createElement("button");
    reset.type = "button";
    reset.className = "chart-reset";
    reset.textContent = "Reset view";
    toolbar.append(summary, reset);
    const hint = document.createElement("p");
    hint.className = "chart-gesture-hint";
    hint.hidden = true;
    hint.textContent = "Pinch/scroll to zoom · Esc to release";

    const modeBar = document.createElement("div");
    modeBar.className = "chart-modes";
    const modes = (model && model.modes) || [];
    let modeIndex = 0;
    if (model && model.initialMode) {
      const found = modes.findIndex((mode) => mode.id === model.initialMode);
      if (found >= 0) modeIndex = found;
    }
    modes.forEach((mode, index) => {
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.mode = mode.id;
      button.textContent = mode.label || mode.id;
      button.addEventListener("click", () => {
        modeIndex = index;
        view = null;
        draw();
      });
      modeBar.appendChild(button);
    });

    const stage = document.createElement("div");
    stage.className = "chart-stage";
    const canvas = document.createElement("canvas");
    const hover = document.createElement("div");
    hover.className = "chart-hover";
    hover.hidden = true;
    stage.append(canvas, hover);

    const legend = document.createElement("ul");
    legend.className = "chart-legend";
    const caption = document.createElement("p");
    caption.className = "chart-caption";
    caption.textContent = (model && model.caption) || "";

    card.append(toolbar, hint, modeBar, stage, legend, caption);
    host.appendChild(card);

    const ctx = canvas.getContext("2d");
    let view = null;
    let layout = [];
    let selection = null;
    let gesture = createGestureState();
    let disposed = false;
    const requested = model && model.focus;
    let focusX = requested && Number.isFinite(requested.x0) && Number.isFinite(requested.x1) && requested.x1 > requested.x0
      ? { x0: requested.x0, x1: requested.x1 }
      : null;

    function noteUserView() {
      if (!focusX) return;
      focusX = null;
      if (model && typeof model.onViewChange === "function") model.onViewChange();
    }

    function activePlots() {
      if (modes.length) return modes[modeIndex].plots || [];
      return (model && model.plots) || [];
    }

    function syncModeButtons() {
      modeBar.hidden = modes.length < 2;
      Array.from(modeBar.children).forEach((button, index) => {
        button.setAttribute("aria-pressed", index === modeIndex ? "true" : "false");
      });
    }

    function domains(plots) {
      let xMin = Infinity;
      let xMax = -Infinity;
      plots.forEach((plot) => {
        (plot.series || []).forEach((series) => {
          const span = extent(series.points || [], (point) => point.x);
          if (span[0] < xMin) xMin = span[0];
          if (span[1] > xMax) xMax = span[1];
        });
      });
      const xDomain = padDomain(xMin, xMax);
      const yDomains = plots.map((plot) => {
        let yMin = Infinity;
        let yMax = -Infinity;
        (plot.series || []).forEach((series) => {
          const span = extent(series.points || [], (point) => point.y);
          if (span[0] < yMin) yMin = span[0];
          if (span[1] > yMax) yMax = span[1];
        });
        (plot.guides || []).forEach((guide) => {
          if (guide.type === "horizontal" && Number.isFinite(guide.y)) {
            yMin = Math.min(yMin, guide.y);
            yMax = Math.max(yMax, guide.y);
          }
          if (guide.type === "identity" && Number.isFinite(xDomain[0])) {
            const lineMin = Math.min(xDomain[0], xDomain[1]);
            const lineMax = Math.max(xDomain[0], xDomain[1]);
            const dataSpan = Number.isFinite(yMin) ? yMax - yMin : 0;
            const expanded = Math.max(yMax, lineMax) - Math.min(yMin, lineMin);
            if (!Number.isFinite(yMin) || expanded <= Math.max(dataSpan, 1e-9) * 1.4) {
              yMin = Math.min(yMin, lineMin);
              yMax = Math.max(yMax, lineMax);
            }
          }
        });
        return padDomain(yMin, yMax);
      });
      return { x: xDomain, y: yDomains };
    }

    function ensureView(plots) {
      if (view && view.y.length === plots.length) return;
      const domain = domains(plots);
      view = {
        x0: focusX ? focusX.x0 : domain.x[0],
        x1: focusX ? focusX.x1 : domain.x[1],
        y: domain.y.map((item) => ({ y0: item[0], y1: item[1] })),
      };
    }

    function resize(plots) {
      const dpr = window.devicePixelRatio || 1;
      const width = Math.max(280, stage.clientWidth || host.clientWidth || 640);
      const height = plots.length > 1 ? 560 : 380;
      stage.style.height = height + "px";
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = width + "px";
      canvas.style.height = height + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      return { width: width, height: height };
    }

    function buildLayout(plots, size) {
      const left = 76;
      const right = 18;
      const gap = 16;
      const header = 8;
      const footer = 8;
      const axis = 46;
      const usable = size.height - header - footer - gap * Math.max(plots.length - 1, 0);
      const slot = usable / Math.max(plots.length, 1);
      layout = plots.map((plot, index) => {
        const top = header + index * (slot + gap);
        return {
          plot: plot,
          left: left,
          right: size.width - right,
          top: top,
          bottom: top + slot - axis,
          y: view.y[index],
        };
      });
    }

    function xToPx(box, x) {
      const span = view.x1 - view.x0 || 1;
      return box.left + ((x - view.x0) / span) * (box.right - box.left);
    }

    function yToPx(box, y) {
      const span = box.y.y1 - box.y.y0 || 1;
      return box.bottom - ((y - box.y.y0) / span) * (box.bottom - box.top);
    }

    function pxToX(box, px) {
      const span = view.x1 - view.x0 || 1;
      return view.x0 + ((px - box.left) / (box.right - box.left)) * span;
    }

    function pxToY(box, py) {
      const span = box.y.y1 - box.y.y0 || 1;
      return box.y.y0 + ((box.bottom - py) / (box.bottom - box.top)) * span;
    }

    function drawBands(box) {
      const bands = box.plot.bands || [];
      if (!bands.length) return;
      ctx.save();
      ctx.beginPath();
      ctx.rect(box.left, box.top, box.right - box.left, box.bottom - box.top);
      ctx.clip();
      bands.forEach((band) => {
        if (!Number.isFinite(band.x0) || !Number.isFinite(band.x1)) return;
        let left = xToPx(box, Math.min(band.x0, band.x1));
        let right = xToPx(box, Math.max(band.x0, band.x1));
        if (right - left < 2) right = left + 2;
        if (right < box.left || left > box.right) return;
        ctx.fillStyle = band.color || "rgba(180, 83, 9, 0.2)";
        ctx.fillRect(left, box.top, right - left, box.bottom - box.top);
      });
      ctx.restore();
    }

    function drawGuide(box, guide) {
      ctx.save();
      ctx.beginPath();
      ctx.rect(box.left, box.top, box.right - box.left, box.bottom - box.top);
      ctx.clip();
      ctx.strokeStyle = "#667085";
      ctx.lineWidth = 1.25;
      ctx.setLineDash([5, 4]);
      ctx.beginPath();
      if (guide.type === "identity") {
        ctx.moveTo(xToPx(box, view.x0), yToPx(box, view.x0));
        ctx.lineTo(xToPx(box, view.x1), yToPx(box, view.x1));
      } else if (guide.type === "horizontal") {
        const y = yToPx(box, guide.y);
        ctx.moveTo(box.left, y);
        ctx.lineTo(box.right, y);
      } else if (guide.type === "vertical") {
        const x = xToPx(box, guide.x);
        ctx.moveTo(x, box.top);
        ctx.lineTo(x, box.bottom);
      }
      ctx.stroke();
      ctx.restore();
    }

    function drawSeries(box, series) {
      const points = series.points || [];
      if (!points.length) return;
      ctx.save();
      ctx.beginPath();
      ctx.rect(box.left, box.top, box.right - box.left, box.bottom - box.top);
      ctx.clip();
      ctx.strokeStyle = series.color || "#1f4b99";
      ctx.fillStyle = series.color || "#1f4b99";
      ctx.lineWidth = series.kind === "line" || !series.kind ? 1.75 : 1.25;
      ctx.setLineDash(series.dash || []);
      if (!series.kind || series.kind === "line") {
        ctx.beginPath();
        let started = false;
        points.forEach((point) => {
          if (!Number.isFinite(point.x) || !Number.isFinite(point.y)) return;
          const x = xToPx(box, point.x);
          const y = yToPx(box, point.y);
          if (!started) {
            ctx.moveTo(x, y);
            started = true;
          } else ctx.lineTo(x, y);
        });
        ctx.stroke();
      } else {
        points.forEach((point) => {
          if (!Number.isFinite(point.x) || !Number.isFinite(point.y)) return;
          const x = xToPx(box, point.x);
          const y = yToPx(box, point.y);
          if (series.kind === "stems") {
            ctx.beginPath();
            ctx.moveTo(x, yToPx(box, 0));
            ctx.lineTo(x, y);
            ctx.stroke();
          }
          ctx.beginPath();
          ctx.arc(x, y, series.kind === "stems" ? 3.2 : 3.6, 0, Math.PI * 2);
          ctx.fill();
        });
      }
      ctx.restore();
    }

    function drawGrid(box) {
      ctx.save();
      ctx.lineWidth = 1;
      ctx.setLineDash([]);
      ctx.strokeStyle = "#ece8e1";
      ctx.beginPath();
      ticks(box.y.y0, box.y.y1, 4).forEach((tick) => {
        const y = yToPx(box, tick);
        if (y < box.top - 1 || y > box.bottom + 1) return;
        ctx.moveTo(box.left, y);
        ctx.lineTo(box.right, y);
      });
      ticks(view.x0, view.x1, 6).forEach((tick) => {
        const x = xToPx(box, tick);
        if (x < box.left - 1 || x > box.right + 1) return;
        ctx.moveTo(x, box.top);
        ctx.lineTo(x, box.bottom);
      });
      ctx.stroke();
      ctx.restore();
    }

    function drawAxes(box, plot, last) {
      ctx.save();
      ctx.strokeStyle = "#c9c3b8";
      ctx.fillStyle = "#444";
      ctx.lineWidth = 1;
      ctx.setLineDash([]);
      ctx.font = "12px sans-serif";
      ctx.beginPath();
      ctx.moveTo(box.left, box.top);
      ctx.lineTo(box.left, box.bottom);
      ctx.lineTo(box.right, box.bottom);
      ctx.stroke();

      const yTicks = ticks(box.y.y0, box.y.y1, 4);
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      yTicks.forEach((tick) => {
        const y = yToPx(box, tick);
        if (y < box.top - 1 || y > box.bottom + 1) return;
        ctx.fillText(formatTick(tick), box.left - 8, y);
      });

      const xTicks = ticks(view.x0, view.x1, 6);
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      let lastRight = -Infinity;
      xTicks.forEach((tick) => {
        const x = xToPx(box, tick);
        if (x < box.left - 1 || x > box.right + 1) return;
        const label = formatTick(tick);
        const width = ctx.measureText(label).width;
        if (x - width / 2 < lastRight + 8) return;
        ctx.fillText(label, x, box.bottom + 4);
        lastRight = x + width / 2;
      });

      if (last && plot.xLabel) {
        ctx.textAlign = "center";
        ctx.textBaseline = "bottom";
        ctx.fillStyle = "#333";
        ctx.fillText(plot.xLabel, (box.left + box.right) / 2, box.bottom + 40);
      }
      if (plot.yLabel) {
        ctx.save();
        ctx.translate(14, (box.top + box.bottom) / 2);
        ctx.rotate(-Math.PI / 2);
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = "#333";
        ctx.fillText(plot.yLabel, 0, 0);
        ctx.restore();
      }
      ctx.restore();
    }

    function drawLegend(plots) {
      legend.replaceChildren();
      const seen = new Set();
      plots.forEach((plot) => {
        (plot.series || []).forEach((series) => {
          if (!series.name || seen.has(series.name) || !(series.points || []).length) return;
          seen.add(series.name);
          const item = document.createElement("li");
          const swatch = document.createElement("i");
          swatch.style.background = series.color || "#1f4b99";
          item.append(swatch, document.createTextNode(series.name));
          legend.appendChild(item);
        });
        (plot.guides || []).forEach((guide) => {
          const name = guide.label || (guide.type === "identity" ? "y = x" : "");
          if (!name || seen.has(name)) return;
          seen.add(name);
          const item = document.createElement("li");
          const swatch = document.createElement("i");
          swatch.style.background = "#667085";
          item.append(swatch, document.createTextNode(name));
          legend.appendChild(item);
        });
        (plot.bands || []).forEach((band) => {
          if (!band.label || seen.has(band.label)) return;
          seen.add(band.label);
          const item = document.createElement("li");
          const swatch = document.createElement("i");
          swatch.style.background = band.swatch || band.color || "#b45309";
          item.append(swatch, document.createTextNode(band.label));
          legend.appendChild(item);
        });
      });
    }

    function draw() {
      if (disposed) return;
      const plots = activePlots();
      syncModeButtons();
      const size = resize(plots);
      ensureView(plots);
      buildLayout(plots, size);
      ctx.clearRect(0, 0, size.width, size.height);
      ctx.fillStyle = "#fffcf8";
      layout.forEach((box) => {
        ctx.fillRect(box.left, box.top, box.right - box.left, box.bottom - box.top);
      });
      if (!plots.length) {
        ctx.fillStyle = "#555";
        ctx.font = "14px sans-serif";
        ctx.textAlign = "left";
        ctx.fillText("Not enough packets to chart.", 16, 28);
        legend.replaceChildren();
        return;
      }
      layout.forEach((box) => {
        drawBands(box);
        drawGrid(box);
      });
      layout.forEach((box, index) => {
        (box.plot.guides || []).forEach((guide) => drawGuide(box, guide));
        (box.plot.series || []).forEach((series) => drawSeries(box, series));
        drawAxes(box, box.plot, index === layout.length - 1);
      });
      drawLegend(plots);
      drawSelection();
      canvas.setAttribute("aria-label", summary.textContent || "Chart");
    }

    function drawSelection() {
      if (!selection || !layout.length) return;
      const box0 = layout[0];
      let left = Math.min(selection.x0, selection.x1);
      let right = Math.max(selection.x0, selection.x1);
      left = clamp(left, box0.left, box0.right);
      right = clamp(right, box0.left, box0.right);
      if (right - left < 1) return;
      ctx.save();
      ctx.fillStyle = "rgba(31, 75, 153, 0.16)";
      ctx.strokeStyle = "#1f4b99";
      ctx.lineWidth = 1;
      ctx.setLineDash([]);
      layout.forEach((box) => {
        const width = Math.max(right - left, 1);
        const height = box.bottom - box.top;
        ctx.fillRect(left, box.top, width, height);
        ctx.strokeRect(left + 0.5, box.top + 0.5, Math.max(width - 1, 0), Math.max(height - 1, 0));
      });
      ctx.restore();
    }

    function syncActiveChrome() {
      card.classList.toggle("is-active", !!gesture.active);
      card.classList.toggle("is-selecting", !!(gesture.pointer && gesture.pointer.dragging));
      hint.hidden = !gesture.active;
    }

    function applyGesture(event) {
      const step = reduceGesture(gesture, event);
      gesture = step.state;
      syncActiveChrome();
      if (step.effect && step.effect.action === "release") selection = null;
      return step;
    }

    function localPoint(event) {
      const rect = canvas.getBoundingClientRect();
      return { x: event.clientX - rect.left, y: event.clientY - rect.top };
    }

    function boxAt(py) {
      for (let i = 0; i < layout.length; i++) {
        const box = layout[i];
        if (py >= box.top && py <= box.bottom) return box;
      }
      return null;
    }

    function hideHover() {
      hover.hidden = true;
    }

    function showHover(event) {
      const rect = canvas.getBoundingClientRect();
      const mouseX = event.clientX - rect.left;
      const mouseY = event.clientY - rect.top;
      const box = boxAt(mouseY);
      if (!box || mouseX < box.left || mouseX > box.right) {
        hideHover();
        return;
      }
      const dataX = pxToX(box, mouseX);
      let best = null;
      (box.plot.series || []).forEach((series) => {
        const points = series.points || [];
        const index = nearestIndex(points, dataX);
        if (index < 0) return;
        const point = points[index];
        const px = xToPx(box, point.x);
        const py = yToPx(box, point.y);
        const dx = Math.abs(px - mouseX);
        const dy = Math.abs(py - mouseY);
        const line = !series.kind || series.kind === "line";
        if (line) {
          if (dx > 28) return;
        } else if (Math.hypot(dx, dy) > 16) return;
        const score = line ? dx : dx * 3 + dy;
        if (!best || score < best.score) best = { score: score, series: series, point: point, px: px, py: py };
      });
      if (!best) {
        hideHover();
        return;
      }
      const lines = [box.plot.xLabel + ": " + formatReadout(best.point.x)];
      (box.plot.series || []).forEach((series) => {
        const points = series.points || [];
        const index = nearestIndex(points, best.point.x);
        if (index < 0) return;
        const point = points[index];
        if (Math.abs(xToPx(box, point.x) - best.px) > 10) return;
        lines.push(series.name + ": " + formatReadout(point.y));
      });
      if (best.point.note) lines.push(best.point.note);
      hover.replaceChildren();
      lines.forEach((line) => {
        const row = document.createElement("div");
        row.textContent = line;
        hover.appendChild(row);
      });
      hover.hidden = false;
      const hostRect = stage.getBoundingClientRect();
      let left = event.clientX - hostRect.left + 14;
      let top = event.clientY - hostRect.top + 14;
      hover.style.left = left + "px";
      hover.style.top = top + "px";
      const bounds = stage.getBoundingClientRect();
      const tip = hover.getBoundingClientRect();
      if (tip.right > bounds.right - 4) hover.style.left = Math.max(4, left - tip.width - 24) + "px";
      if (tip.bottom > bounds.bottom - 4) hover.style.top = Math.max(4, top - tip.height - 24) + "px";
    }

    function applyZoomAt(clientX, clientY, factor) {
      if (!view || !(factor > 0) || factor === 1 || !layout.length) return;
      const rect = canvas.getBoundingClientRect();
      const mouseX = clientX - rect.left;
      const mouseY = clientY - rect.top;
      const box = boxAt(mouseY) || layout[0];
      if (!box) return;
      noteUserView();
      const anchorX = pxToX(box, clamp(mouseX, box.left, box.right));
      const nextX = zoomRange(view.x0, view.x1, anchorX, factor);
      view.x0 = nextX[0];
      view.x1 = nextX[1];
      const anchorY = pxToY(box, clamp(mouseY, box.top, box.bottom));
      const nextY = zoomRange(box.y.y0, box.y.y1, anchorY, factor);
      box.y.y0 = nextY[0];
      box.y.y1 = nextY[1];
      draw();
    }

    function applyPan(panPixelsX, panPixelsY) {
      if (!view || !layout.length) return;
      const box = layout[0];
      const fracX = panFraction(panPixelsX, 0, box.right - box.left);
      let moved = false;
      if (fracX) {
        const next = panRange(view.x0, view.x1, fracX);
        if (next[0] !== view.x0 || next[1] !== view.x1) {
          view.x0 = next[0];
          view.x1 = next[1];
          moved = true;
        }
      }
      if (panPixelsY) {
        layout.forEach((plotBox, index) => {
          const fraction = panFraction(panPixelsY, 0, plotBox.bottom - plotBox.top);
          if (!fraction) return;
          const item = view.y[index];
          const next = panRange(item.y0, item.y1, fraction);
          if (next[0] === item.y0 && next[1] === item.y1) return;
          item.y0 = next[0];
          item.y1 = next[1];
          moved = true;
        });
      }
      if (!moved) return;
      noteUserView();
      draw();
    }

    function onWheel(event) {
      const step = applyGesture({
        kind: "wheel",
        deltaX: event.deltaX,
        deltaY: event.deltaY,
        deltaMode: event.deltaMode,
        ctrlKey: event.ctrlKey,
        shiftKey: event.shiftKey,
      });
      const effect = step.effect;
      if (effect.preventDefault) event.preventDefault();
      if (effect.action === "zoom") applyZoomAt(event.clientX, event.clientY, effect.factor);
      else if (effect.action === "pan") applyPan(effect.panPixelsX, effect.panPixelsY);
    }

    function onSafariGesture(event) {
      const step = applyGesture({ kind: "safari-gesture", type: event.type, scale: event.scale });
      if (step.effect.preventDefault) event.preventDefault();
      if (step.effect.zoom) applyZoomAt(event.clientX, event.clientY, step.effect.factor);
    }

    function touchDistance(touches) {
      if (!touches || touches.length < 2) return 0;
      return Math.hypot(touches[0].clientX - touches[1].clientX, touches[0].clientY - touches[1].clientY);
    }

    let touchPinch = null;

    function onTouchStart(event) {
      if (event.touches.length >= 2) {
        const hadSelection = !!selection;
        applyGesture({ kind: "pointercancel" });
        selection = null;
        if (hadSelection) draw();
      }
      const step = applyGesture({ kind: "touch", phase: "start", touchCount: event.touches.length });
      if (step.effect.preventDefault) event.preventDefault();
      touchPinch = step.effect.action === "pinch-start" ? { distance: touchDistance(event.touches) } : null;
    }

    function onTouchMove(event) {
      const step = applyGesture({ kind: "touch", phase: "move", touchCount: event.touches.length });
      if (step.effect.preventDefault) event.preventDefault();
      if (step.effect.action !== "pinch" || !touchPinch || event.touches.length < 2) return;
      const distance = touchDistance(event.touches);
      const factor = touchPinchFactor(touchPinch.distance, distance);
      touchPinch.distance = distance;
      if (factor === 1) return;
      const centerX = (event.touches[0].clientX + event.touches[1].clientX) / 2;
      const centerY = (event.touches[0].clientY + event.touches[1].clientY) / 2;
      applyZoomAt(centerX, centerY, factor);
    }

    function onTouchEnd(event) {
      applyGesture({ kind: "touch", phase: "end", touchCount: event.touches.length });
      if (event.touches.length < 2) touchPinch = null;
    }

    function onPointerDown(event) {
      if (event.button !== undefined && event.button !== 0) return;
      if (event.pointerType === "touch" && event.isPrimary === false) {
        applyGesture({ kind: "pointercancel" });
        selection = null;
        return;
      }
      const point = localPoint(event);
      applyGesture({
        kind: "pointerdown",
        x: point.x,
        y: point.y,
        button: event.button,
        pointerType: event.pointerType,
      });
      if (canvas.setPointerCapture && event.pointerId != null) {
        try { canvas.setPointerCapture(event.pointerId); } catch (error) { /* pointer already gone */ }
      }
    }

    function onPointerMove(event) {
      const point = localPoint(event);
      if (!gesture.pointer) {
        showHover(event);
        return;
      }
      const step = applyGesture({ kind: "pointermove", x: point.x, y: point.y });
      if (step.effect.action === "select-move") {
        selection = { x0: step.effect.x0, x1: step.effect.x1 };
        hideHover();
        draw();
      }
    }

    function finishPointer(event, cancelled) {
      if (cancelled) {
        applyGesture({ kind: "pointercancel" });
        selection = null;
        draw();
        return;
      }
      if (!gesture.pointer) return;
      const point = localPoint(event);
      const step = applyGesture({ kind: "pointerup", x: point.x, y: point.y });
      selection = null;
      if (step.effect.action === "select-commit" && view && layout[0]) {
        const box = layout[0];
        const range = selectionRange(step.effect.x0px, step.effect.x1px, view.x0, view.x1, box.left, box.right);
        if (range) {
          noteUserView();
          view.x0 = range.x0;
          view.x1 = range.x1;
        }
      }
      draw();
    }

    function onPointerUp(event) {
      finishPointer(event, false);
      if (canvas.releasePointerCapture && event.pointerId != null && canvas.hasPointerCapture && canvas.hasPointerCapture(event.pointerId)) {
        try { canvas.releasePointerCapture(event.pointerId); } catch (error) { /* already released */ }
      }
    }

    function onPointerCancel(event) {
      finishPointer(event, true);
    }

    function onLeave() {
      if (!gesture.pointer || !gesture.pointer.dragging) hideHover();
    }

    function onCardClick(event) {
      if (event.target === canvas) return;
      if (event.target.closest && event.target.closest("button")) return;
      applyGesture({ kind: "activate" });
    }

    function onDocumentPointerDown(event) {
      if (!gesture.active) return;
      if (card.contains(event.target)) return;
      const step = applyGesture({ kind: "outside" });
      if (step.effect.action === "release") draw();
    }

    function onKeyDown(event) {
      if (!gesture.active) return;
      const tag = event.target && event.target.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (event.key !== "Escape" && event.key !== "Esc") return;
      const step = applyGesture({ kind: "escape" });
      if (step.effect.action === "release") draw();
    }

    function onVisibility(entries) {
      entries.forEach((entry) => {
        if (entry.isIntersecting || !gesture.active) return;
        const step = applyGesture({ kind: "obscured" });
        if (step.effect.action === "release") draw();
      });
    }

    function resetView() {
      focusX = null;
      view = null;
      selection = null;
      if (model && typeof model.onReset === "function") model.onReset();
      draw();
    }

    card.addEventListener("wheel", onWheel, { passive: false });
    card.addEventListener("gesturestart", onSafariGesture, { passive: false });
    card.addEventListener("gesturechange", onSafariGesture, { passive: false });
    card.addEventListener("gestureend", onSafariGesture, { passive: false });
    card.addEventListener("touchstart", onTouchStart, { passive: false });
    card.addEventListener("touchmove", onTouchMove, { passive: false });
    card.addEventListener("touchend", onTouchEnd);
    card.addEventListener("touchcancel", onTouchEnd);
    card.addEventListener("click", onCardClick);
    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerup", onPointerUp);
    canvas.addEventListener("pointercancel", onPointerCancel);
    canvas.addEventListener("pointerleave", onLeave);
    canvas.addEventListener("dblclick", resetView);
    reset.addEventListener("click", resetView);
    document.addEventListener("pointerdown", onDocumentPointerDown, true);
    document.addEventListener("keydown", onKeyDown);
    const observer = typeof ResizeObserver === "function" ? new ResizeObserver(() => draw()) : null;
    if (observer) observer.observe(stage);
    const visibility = typeof IntersectionObserver === "function" ? new IntersectionObserver(onVisibility) : null;
    if (visibility) visibility.observe(card);
    draw();

    return {
      destroy() {
        disposed = true;
        card.removeEventListener("wheel", onWheel);
        card.removeEventListener("gesturestart", onSafariGesture);
        card.removeEventListener("gesturechange", onSafariGesture);
        card.removeEventListener("gestureend", onSafariGesture);
        card.removeEventListener("touchstart", onTouchStart);
        card.removeEventListener("touchmove", onTouchMove);
        card.removeEventListener("touchend", onTouchEnd);
        card.removeEventListener("touchcancel", onTouchEnd);
        card.removeEventListener("click", onCardClick);
        canvas.removeEventListener("pointerdown", onPointerDown);
        canvas.removeEventListener("pointermove", onPointerMove);
        canvas.removeEventListener("pointerup", onPointerUp);
        canvas.removeEventListener("pointercancel", onPointerCancel);
        canvas.removeEventListener("pointerleave", onLeave);
        canvas.removeEventListener("dblclick", resetView);
        reset.removeEventListener("click", resetView);
        document.removeEventListener("pointerdown", onDocumentPointerDown, true);
        document.removeEventListener("keydown", onKeyDown);
        if (observer) observer.disconnect();
        if (visibility) visibility.disconnect();
      },
    };
  }

  return {
    mountChart: mountChart,
    padDomain: padDomain,
    niceStep: niceStep,
    zoomRange: zoomRange,
    nearestIndex: nearestIndex,
    WHEEL_ZOOM_K: WHEEL_ZOOM_K,
    WHEEL_LINE_PX: WHEEL_LINE_PX,
    WHEEL_PAGE_PX: WHEEL_PAGE_PX,
    DRAG_SELECT_MIN_PX: DRAG_SELECT_MIN_PX,
    normalizeWheelDelta: normalizeWheelDelta,
    wheelSpanFactor: wheelSpanFactor,
    wheelZoomMagnification: wheelZoomMagnification,
    touchPinchFactor: touchPinchFactor,
    gestureSpanFactor: gestureSpanFactor,
    panFraction: panFraction,
    panRange: panRange,
    selectionRange: selectionRange,
    createGestureState: createGestureState,
    reduceGesture: reduceGesture,
    routeWheel: routeWheel,
  };
});
