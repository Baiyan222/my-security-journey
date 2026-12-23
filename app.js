/* ==========================================================================
   网络安全漏洞学习手册 · 交互与渲染
   --------------------------------------------------------------------------
   纯前端实现：hash 路由、目录筛选、搜索高亮、分步动画演示器。
   所有演示内容均为虚构场景与模拟数据，仅用于授权教学。
   ========================================================================== */
(function () {
  "use strict";

  const DATA = window.HANDBOOK_DATA;
  const view = document.getElementById("view");

  if (!DATA || !Array.isArray(DATA.layers)) {
    if (view) {
      view.innerHTML =
        '<div class="fatal-card"><strong>内容数据加载失败</strong><p>请确认 data.js 与 index.html 位于同一目录，然后刷新页面。</p></div>';
    }
    return;
  }

  const AUTOPLAY_MS = 2500;
  const prefersReducedMotion =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const layers = DATA.layers;
  const vulnById = new Map();
  const vulnEntries = [];

  layers.forEach((layer) => {
    layer.categories.forEach((category) => {
      category.vulnerabilities.forEach((vuln) => {
        const entry = {
          vuln,
          layer,
          category,
          index: vulnEntries.length
        };
        vulnEntries.push(entry);
        vulnById.set(vuln.id, entry);
      });
    });
  });

  const totalLayers = layers.length;
  const totalCategories = layers.reduce((sum, layer) => sum + layer.categories.length, 0);
  const totalVulns = vulnEntries.length;
  const totalSteps = vulnEntries.reduce((sum, entry) => sum + (entry.vuln.demo?.steps?.length || 0), 0);
  const highCount = vulnEntries.filter((entry) => entry.vuln.severity === "high").length;
  const mediumCount = vulnEntries.filter((entry) => entry.vuln.severity === "medium").length;

  const els = {
    body: document.body,
    view,
    main: document.getElementById("main-content"),
    catalog: document.getElementById("catalog"),
    catalogMeta: document.getElementById("catalog-meta"),
    navHome: document.getElementById("nav-home"),
    globalSearch: document.getElementById("global-search"),
    searchBox: document.getElementById("search-box"),
    globalClear: document.getElementById("global-search-clear"),
    menuToggle: document.getElementById("menu-toggle"),
    sidebar: document.getElementById("sidebar"),
    sidebarClose: document.getElementById("sidebar-close"),
    overlay: document.getElementById("sidebar-overlay"),
    live: document.getElementById("live-region"),
    searchStatus: document.getElementById("search-status"),
    footerSafety: document.getElementById("footer-safety"),
    footerVersion: document.getElementById("footer-version")
  };

  const mobileMedia = window.matchMedia("(max-width: 920px)");
  const isMobile = () => mobileMedia.matches;

  const state = {
    query: "",
    route: { name: "home" },
    sidebarOpen: false,
    autoPlay: true,
    openLayers: new Set(layers.map((layer) => layer.id)),
    openCategories: new Set(
      layers.flatMap((layer) => layer.categories.map((category) => category.id))
    ),
    player: null
  };

  const ESCAPE_MAP = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  };

  function escapeHtml(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (char) => ESCAPE_MAP[char]);
  }

  function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function pad2(value) {
    return String(value).padStart(2, "0");
  }

  function vulnHref(id) {
    return "#/vuln/" + encodeURIComponent(id);
  }

  function norm(value) {
    return String(value == null ? "" : value).trim().toLocaleLowerCase();
  }

  function severityLabel(severity) {
    return severity === "high" ? "高" : severity === "medium" ? "中" : "低";
  }

  function severityClass(severity) {
    return severity === "high" ? "high" : severity === "medium" ? "medium" : "low";
  }

  function highlight(value, query) {
    const text = String(value == null ? "" : value);
    const q = String(query == null ? "" : query).trim();
    if (!q) return escapeHtml(text);
    const re = new RegExp("(" + escapeRegExp(q) + ")", "gi");
    return text
      .split(re)
      .map((part, index) => (index % 2 === 1 ? `<mark>${escapeHtml(part)}</mark>` : escapeHtml(part)))
      .join("");
  }

  function searchInfo(vuln, ql) {
    if (!ql) {
      return { matched: true, keyword: null, nameMatch: false, enMatch: false };
    }
    const name = String(vuln.name).toLocaleLowerCase();
    const en = String(vuln.en).toLocaleLowerCase();
    const id = String(vuln.id).toLocaleLowerCase();
    const keywords = Array.isArray(vuln.keywords) ? vuln.keywords : [];
    const nameMatch = name.includes(ql);
    const enMatch = en.includes(ql);
    const idMatch = id.includes(ql);
    const keyword = keywords.find((item) => String(item).toLocaleLowerCase().includes(ql)) || null;
    return {
      matched: nameMatch || enMatch || idMatch || Boolean(keyword),
      keyword,
      nameMatch,
      enMatch
    };
  }

  function getSearchMatches(query) {
    const ql = norm(query);
    return vulnEntries.filter((entry) => searchInfo(entry.vuln, ql).matched);
  }

  function countLayerVulns(layer) {
    return layer.categories.reduce((sum, category) => sum + category.vulnerabilities.length, 0);
  }

  function getFirstEntryOfLayer(layer) {
    return vulnEntries.find((entry) => entry.layer.id === layer.id) || vulnEntries[0];
  }

  function paragraphs(text, className) {
    return String(text || "")
      .split(/\n\s*\n/)
      .map(
        (part) =>
          `<p class="${className}">${escapeHtml(part).replace(/\n/g, "<br>")}</p>`
      )
      .join("");
  }

  function sceneType(scene) {
    const prefix = String(scene || "").split("·")[0].trim();
    if (prefix.includes("浏览器")) return "browser";
    if (prefix.includes("网络")) return "network";
    return "terminal";
  }

  function sceneIcon(type) {
    return type === "browser" ? "🌐" : type === "network" ? "🛰️" : "💻";
  }

  function focusWithoutScroll(element) {
    if (element && typeof element.focus === "function") {
      element.focus({ preventScroll: true });
    }
  }

  function announce(message) {
    if (!els.live) return;
    els.live.textContent = "";
    window.setTimeout(() => {
      els.live.textContent = message;
    }, 30);
  }

  /* ------------------------------------------------------------------------
     搜索
     ------------------------------------------------------------------------ */

  function syncSearchUI(skipId) {
    [els.globalSearch, document.getElementById("hero-search")].forEach((input) => {
      if (input && input.id !== skipId && input.value !== state.query) {
        input.value = state.query;
      }
    });

    const hasText = state.query.length > 0;
    if (els.searchBox) els.searchBox.classList.toggle("has-query", hasText);
    if (els.globalClear) els.globalClear.hidden = !hasText;

    const heroClear = document.querySelector("#hero-search + .search-clear");
    if (heroClear) heroClear.hidden = !hasText;
  }

  function updateSearchStatus() {
    if (!els.searchStatus) return;
    const q = state.query.trim();
    if (!q) {
      els.searchStatus.textContent = "";
      return;
    }
    const count = getSearchMatches(q).length;
    els.searchStatus.textContent = count
      ? `搜索“${q}”找到 ${count} 个漏洞。`
      : `搜索“${q}”没有找到匹配的漏洞。`;
  }

  function setQuery(value, source) {
    state.query = String(value == null ? "" : value);
    const skipId =
      source === "global" ? "global-search" : source === "hero" ? "hero-search" : null;
    syncSearchUI(skipId);
    renderCatalog();
    if (state.route.name === "home") renderHomeResults();
    updateSearchStatus();
  }

  function focusSearch(targetId) {
    const target = document.getElementById(targetId) || els.globalSearch;
    if (!target) return;
    focusWithoutScroll(target);
    if (typeof target.select === "function") target.select();
  }

  function clearSearch(targetId) {
    setQuery("", "clear");
    focusSearch(targetId || "global-search");
  }

  function handleSearchKeydown(event) {
    if (event.key !== "Escape") return;
    if (event.target.value) {
      event.preventDefault();
      event.stopPropagation();
      setQuery("", "clear");
    } else {
      event.stopPropagation();
      event.target.blur();
    }
  }

  /* ------------------------------------------------------------------------
     目录树
     ------------------------------------------------------------------------ */

  function chevronSvg() {
    return (
      '<svg class="chevron" viewBox="0 0 20 20" width="14" height="14" aria-hidden="true" focusable="false">' +
      '<path d="m5 7.5 5 5 5-5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>' +
      "</svg>"
    );
  }

  function leafMarkup(vuln, info, q) {
    const isActive = state.route.name === "detail" && state.route.id === vuln.id;
    const keywordLine =
      q && info.keyword && !info.nameMatch && !info.enMatch
        ? `<span class="leaf-context">关键词：${highlight(info.keyword, q)}</span>`
        : "";
    const severity = severityClass(vuln.severity);
    const label = severityLabel(vuln.severity);
    return (
      `<li class="tree-leaf">` +
      `<a class="tree-leaf-link${isActive ? " is-active" : ""}" href="${vulnHref(vuln.id)}"${isActive ? ' aria-current="page"' : ""}>` +
      `<span class="leaf-main">` +
      `<span class="leaf-name">${highlight(vuln.name, q)}</span>` +
      `<span class="leaf-en">${highlight(vuln.en, q)}</span>` +
      keywordLine +
      `</span>` +
      `<span class="sev-badge ${severity}" aria-label="严重级别：${label}">${label}</span>` +
      `</a></li>`
    );
  }

  function renderCatalog() {
    if (!els.catalog) return;

    const q = state.query.trim();
    const ql = norm(q);
    const layerParts = [];
    let matchCount = 0;

    layers.forEach((layer) => {
      let layerMatches = 0;
      const classParts = [];

      layer.categories.forEach((category) => {
        const items = category.vulnerabilities.map((vuln) => ({
          vuln,
          info: searchInfo(vuln, ql)
        }));
        const visible = q ? items.filter((item) => item.info.matched) : items;
        layerMatches += visible.length;
        if (q && visible.length === 0) return;

        const open = q ? true : state.openCategories.has(category.id);
        const count = visible.length;
        const categoryChildrenId = `category-children-${category.id}`;
        const leaves = visible
          .map((item) => leafMarkup(item.vuln, item.info, q))
          .join("");

        let categoryRow;
        if (q) {
          categoryRow =
            `<div class="tree-row class-row is-static">` +
            `<span class="tree-chevron">${chevronSvg()}</span>` +
            `<span class="tree-icon class-icon" aria-hidden="true">${escapeHtml(category.icon)}</span>` +
            `<span class="tree-label"><span class="tree-name">${escapeHtml(category.name)}</span></span>` +
            `<span class="tree-count" aria-label="匹配 ${count} 个漏洞">${count}</span>` +
            `</div>`;
        } else {
          categoryRow =
            `<button class="tree-row class-row" type="button" data-toggle-category="${escapeHtml(category.id)}" data-category-id="${escapeHtml(category.id)}" aria-expanded="${open}" aria-controls="${categoryChildrenId}">` +
            `<span class="tree-chevron">${chevronSvg()}</span>` +
            `<span class="tree-icon class-icon" aria-hidden="true">${escapeHtml(category.icon)}</span>` +
            `<span class="tree-label"><span class="tree-name">${escapeHtml(category.name)}</span></span>` +
            `<span class="tree-count" aria-label="共 ${category.vulnerabilities.length} 个漏洞">${category.vulnerabilities.length}</span>` +
            `</button>`;
        }

        classParts.push(
          `<li class="tree-class" data-category-id="${escapeHtml(category.id)}">` +
            categoryRow +
            `<ul class="tree-leaves" id="${categoryChildrenId}"${open ? "" : " hidden"}>${leaves}</ul>` +
            `</li>`
        );
      });

      if (q && layerMatches === 0) return;
      if (q) matchCount += layerMatches;

      const open = q ? true : state.openLayers.has(layer.id);
      const layerChildrenId = `layer-children-${layer.id}`;
      const count = q ? layerMatches : countLayerVulns(layer);
      const countLabel = q ? `匹配 ${count} 个漏洞` : `共 ${count} 个漏洞`;

      let layerRow;
      if (q) {
        layerRow =
          `<div class="tree-row layer-row is-static">` +
          `<span class="tree-chevron">${chevronSvg()}</span>` +
          `<span class="tree-icon layer-icon" aria-hidden="true">${escapeHtml(layer.icon)}</span>` +
          `<span class="tree-label"><span class="tree-name">${escapeHtml(layer.name)}</span><span class="tree-en">${escapeHtml(layer.en)}</span></span>` +
          `<span class="tree-count" aria-label="${countLabel}">${count}</span>` +
          `</div>`;
      } else {
        layerRow =
          `<button class="tree-row layer-row" type="button" data-toggle-layer="${escapeHtml(layer.id)}" aria-expanded="${open}" aria-controls="${layerChildrenId}">` +
          `<span class="tree-chevron">${chevronSvg()}</span>` +
          `<span class="tree-icon layer-icon" aria-hidden="true">${escapeHtml(layer.icon)}</span>` +
          `<span class="tree-label"><span class="tree-name">${escapeHtml(layer.name)}</span><span class="tree-en">${escapeHtml(layer.en)}</span></span>` +
          `<span class="tree-count" aria-label="${countLabel}">${count}</span>` +
          `</button>`;
      }

      layerParts.push(
        `<li class="tree-layer" data-layer-id="${escapeHtml(layer.id)}">` +
          layerRow +
          `<div class="tree-children" id="${layerChildrenId}"${open ? "" : " hidden"}>` +
          `<ul class="tree-classes">${classParts.join("")}</ul>` +
          `</div>` +
          `</li>`
      );
    });

    if (q && matchCount === 0) {
      els.catalog.innerHTML =
        `<div class="catalog-empty">` +
        `<span class="empty-glyph" aria-hidden="true">🔎</span>` +
        `<p class="empty-title">目录里没有匹配项</p>` +
        `<p class="empty-copy">没有找到与“${escapeHtml(q)}”匹配的漏洞名称、英文名或关键词。</p>` +
        `<button class="btn btn-small btn-ghost" type="button" data-action="clear-search" data-focus="global-search">清空搜索</button>` +
        `</div>`;
    } else if (q) {
      els.catalog.innerHTML = `<ul class="tree" aria-label="筛选后的漏洞目录">${layerParts.join("")}</ul>`;
    } else {
      els.catalog.innerHTML = `<ul class="tree" aria-label="按层、类、漏洞组织的目录">${layerParts.join("")}</ul>`;
    }

    if (els.catalogMeta) {
      if (q) {
        els.catalogMeta.innerHTML = `匹配 <strong>${matchCount}</strong> / ${totalVulns} 个漏洞`;
      } else {
        els.catalogMeta.textContent = `${totalLayers} 层 · ${totalCategories} 类 · ${totalVulns} 个漏洞`;
      }
    }
  }

  function toggleTreeNode(button) {
    const targetId = button.getAttribute("aria-controls");
    const target = targetId ? document.getElementById(targetId) : null;
    const expanded = button.getAttribute("aria-expanded") === "true";
    button.setAttribute("aria-expanded", String(!expanded));
    if (target) target.hidden = expanded;

    if (button.hasAttribute("data-toggle-layer")) {
      const id = button.getAttribute("data-toggle-layer");
      if (expanded) state.openLayers.delete(id);
      else state.openLayers.add(id);
    } else if (button.hasAttribute("data-toggle-category")) {
      const id = button.getAttribute("data-toggle-category");
      if (expanded) state.openCategories.delete(id);
      else state.openCategories.add(id);
    }
  }

  function treeFocusableItems() {
    if (!els.catalog) return [];
    return Array.from(els.catalog.querySelectorAll("a[href], button")).filter(
      (element) => !element.closest("[hidden]") && element.disabled !== true
    );
  }

  function handleCatalogClick(event) {
    const clearButton = event.target.closest('[data-action="clear-search"]');
    if (clearButton) {
      event.preventDefault();
      clearSearch(clearButton.getAttribute("data-focus") || "global-search");
      return;
    }

    const toggle = event.target.closest("[data-toggle-layer], [data-toggle-category]");
    if (toggle) toggleTreeNode(toggle);
  }

  function handleCatalogKeydown(event) {
    const items = treeFocusableItems();
    const currentIndex = items.indexOf(document.activeElement);
    if (currentIndex === -1) return;

    if (event.key === "ArrowDown") {
      event.preventDefault();
      items[(currentIndex + 1) % items.length].focus();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      items[(currentIndex - 1 + items.length) % items.length].focus();
    } else if (event.key === "ArrowRight") {
      const item = items[currentIndex];
      if (item.matches("[data-toggle-layer], [data-toggle-category]") && item.getAttribute("aria-expanded") === "false") {
        event.preventDefault();
        toggleTreeNode(item);
      }
    } else if (event.key === "ArrowLeft") {
      const item = items[currentIndex];
      if (item.matches("[data-toggle-layer], [data-toggle-category]") && item.getAttribute("aria-expanded") === "true") {
        event.preventDefault();
        toggleTreeNode(item);
      }
    }
  }

  /* ------------------------------------------------------------------------
     首页
     ------------------------------------------------------------------------ */

  function layerCardMarkup(layer) {
    const count = countLayerVulns(layer);
    const categories = layer.categories
      .map((category) => {
        const chips = category.vulnerabilities
          .map(
            (vuln) =>
              `<a class="vuln-chip" href="${vulnHref(vuln.id)}">` +
              `<span class="sev-dot ${severityClass(vuln.severity)}" aria-hidden="true"></span>` +
              `<span>${escapeHtml(vuln.name)}</span>` +
              `</a>`
          )
          .join("");
        return (
          `<div class="layer-cat">` +
          `<div class="layer-cat-head">` +
          `<span class="layer-cat-name"><span aria-hidden="true">${escapeHtml(category.icon)}</span> ${escapeHtml(category.name)}</span>` +
          `<span class="layer-cat-count">${category.vulnerabilities.length}</span>` +
          `</div>` +
          `<div class="vuln-chips">${chips}</div>` +
          `</div>`
        );
      })
      .join("");

    return (
      `<article class="layer-card">` +
      `<div class="layer-card-head">` +
      `<span class="layer-card-icon" aria-hidden="true">${escapeHtml(layer.icon)}</span>` +
      `<div class="layer-card-title"><span class="layer-card-en">${escapeHtml(layer.en)}</span><h3>${escapeHtml(layer.name)}</h3></div>` +
      `<span class="layer-card-total">${count}<small>漏洞</small></span>` +
      `</div>` +
      `<p class="layer-card-desc">${escapeHtml(layer.description)}</p>` +
      `<div class="layer-cats">${categories}</div>` +
      `</article>`
    );
  }

  function buildHomeMarkup() {
    const qActive = state.query.trim().length > 0;
    const first = vulnEntries[0];
    const firstLayer = first ? first.layer : layers[0];

    const pathCards = layers
      .map((layer, index) => {
        const firstEntry = getFirstEntryOfLayer(layer);
        const count = countLayerVulns(layer);
        return (
          `<a class="path-card" href="${vulnHref(firstEntry.vuln.id)}" aria-label="学习阶段 ${index + 1}：${escapeHtml(layer.name)}，从${escapeHtml(firstEntry.vuln.name)}开始">` +
          `<span class="path-index">${pad2(index + 1)}</span>` +
          `<span class="path-icon" aria-hidden="true">${escapeHtml(layer.icon)}</span>` +
          `<span class="path-kicker">阶段 ${index + 1} · ${count} 个漏洞</span>` +
          `<h3>${escapeHtml(layer.name)}</h3>` +
          `<p>${escapeHtml(layer.description)}</p>` +
          `<span class="path-start">从「${escapeHtml(firstEntry.vuln.name)}」开始 <span aria-hidden="true">→</span></span>` +
          `</a>`
        );
      })
      .join("");

    const layerCards = layers.map((layer) => layerCardMarkup(layer)).join("");

    return (
      `<div class="page home-page">` +
      `<section class="hero" aria-labelledby="home-title">` +
      `<div class="hero-copy">` +
      `<span class="eyebrow"><span class="eyebrow-mark" aria-hidden="true"></span>手册简介 · NETWORK SECURITY FIELD GUIDE</span>` +
      `<h1 id="home-title">把漏洞原理，<br><span class="text-gradient">拆成看得见</span>的分步演示。</h1>` +
      `<p class="hero-lead">${escapeHtml(DATA.meta.subtitle)} 从输入边界到身份系统，沿着风险形成的路径，一边看演示，一边把可执行的防御清单带回项目。</p>` +
      `<div class="hero-riskline">` +
      `<span class="risk-chip"><span class="sev-dot high" aria-hidden="true"></span>${highCount} 个高危</span>` +
      `<span class="risk-chip"><span class="sev-dot medium" aria-hidden="true"></span>${mediumCount} 个中危</span>` +
      `<span class="risk-chip subtle">${totalSteps} 个演示步骤</span>` +
      `</div>` +
      `<div class="hero-actions">` +
      `<a class="btn btn-primary btn-large" href="${vulnHref(first.vuln.id)}"><span aria-hidden="true">▶</span> 从「${escapeHtml(first.vuln.name)}」开始</a>` +
      `<button class="btn btn-ghost btn-large" type="button" data-scroll-to="learning-path">查看学习路径 <span aria-hidden="true">↓</span></button>` +
      `</div>` +
      `<div class="hero-search-block">` +
      `<label class="hero-search-label" for="hero-search">在手册中搜索</label>` +
      `<div class="hero-search-box">` +
      `<svg viewBox="0 0 24 24" width="19" height="19" aria-hidden="true" focusable="false"><circle cx="11" cy="11" r="6.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="m16 16 4.2 4.2" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>` +
      `<input id="hero-search" type="search" placeholder="试试：SQL 注入、XSS、XXE、越权、竞态…" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="60" aria-controls="catalog" value="${escapeHtml(state.query)}">` +
      `<button class="search-clear" type="button" data-action="clear-search" data-focus="hero-search" aria-label="清空首页搜索"${state.query.length ? "" : " hidden"}>×</button>` +
      `</div>` +
      `<div class="search-examples" aria-label="搜索示例">` +
      `<span>快速试试</span>` +
      `<button type="button" class="example-chip" data-search-example="SQL">SQL</button>` +
      `<button type="button" class="example-chip" data-search-example="XSS">XSS</button>` +
      `<button type="button" class="example-chip" data-search-example="XXE">XXE</button>` +
      `<button type="button" class="example-chip" data-search-example="SSTI">SSTI</button>` +
      `<button type="button" class="example-chip" data-search-example="越权">越权</button>` +
      `<button type="button" class="example-chip" data-search-example="供应链">供应链</button>` +
      `<button type="button" class="example-chip" data-search-example="CSRF">CSRF</button>` +
      `</div>` +
      `</div>` +
      `</div>` +
      `<div class="hero-visual" aria-hidden="true">` +
      `<div class="hero-console">` +
      `<div class="console-bar"><span class="console-dots"><i></i><i></i><i></i></span><span class="console-name">vuln-trace.log</span><span class="console-state">SIMULATED</span></div>` +
      `<div class="console-body">` +
      `<p><span class="console-prompt">$</span> handbook --init</p>` +
      `<p class="console-muted">loading learning path ...</p>` +
      `<p class="console-ok"><span>✓</span> ${totalLayers} layers · ${totalCategories} categories · ${totalVulns} vulnerabilities</p>` +
      `<p><span class="console-prompt">$</span> open sql-injection</p>` +
      `<div class="console-flow"><span>输入</span><b>→</b><span>查询</span><b>→</b><span>影响</span><b>→</b><span class="flow-safe">防御</span></div>` +
      `<div class="console-meter"><span class="meter-label">AUTOPLAY</span><span class="meter-track"><span></span></span><span>2.5s / step</span></div>` +
      `<p class="console-cursor"><span class="console-prompt">$</span> <span class="cursor-block"></span></p>` +
      `</div>` +
      `</div>` +
      `<div class="hero-float hero-float-top"><span class="float-dot" aria-hidden="true"></span><span><strong>授权教学</strong><small>虚构场景 · 模拟数据</small></span></div>` +
      `<div class="hero-float hero-float-bottom"><strong>${vulnEntries.length}</strong><span>个漏洞<br><small>可暂停 · 可步进</small></span></div>` +
      `</div>` +
      `</section>` +

      `<section class="stats-grid" aria-label="手册内容统计">` +
      `<article class="stat-card stat-blue"><span class="stat-icon" aria-hidden="true">🧱</span><span class="stat-value" id="stat-layers">${totalLayers}</span><span class="stat-label">学习层</span><span class="stat-note">应用 → 系统 → 网络 → 架构</span></article>` +
      `<article class="stat-card stat-violet"><span class="stat-icon" aria-hidden="true">🗂️</span><span class="stat-value" id="stat-categories">${totalCategories}</span><span class="stat-label">知识类</span><span class="stat-note">把风险放进清晰的概念框架</span></article>` +
      `<article class="stat-card stat-red"><span class="stat-icon" aria-hidden="true">🛡️</span><span class="stat-value" id="stat-vulns">${totalVulns}</span><span class="stat-label">漏洞条目</span><span class="stat-note">${highCount} 高危 · ${mediumCount} 中危</span></article>` +
      `<article class="stat-card stat-green"><span class="stat-icon" aria-hidden="true">🎬</span><span class="stat-value" id="stat-demos">${totalVulns}</span><span class="stat-label">动画演示</span><span class="stat-note">${totalSteps} 个步骤 · 每步 2.5 秒</span></article>` +
      `</section>` +

      `<section class="search-results-section" id="home-search-results"${qActive ? "" : " hidden"}></section>` +

      `<div id="home-browse"${qActive ? " hidden" : ""}>` +
      `<section class="home-section" id="learning-path" aria-labelledby="learning-path-title">` +
      `<div class="section-heading"><div><span class="section-kicker">LEARNING PATH</span><h2 id="learning-path-title">学习路径</h2></div><p class="section-side">从用户输入开始，逐步走向系统、网络与整条供应链。建议按层推进，每学完一个漏洞，先复述原理，再对照防御清单。</p></div>` +
      `<div class="path-grid">${pathCards}</div>` +
      `</section>` +

      `<section class="home-section" id="layers" aria-labelledby="layers-title">` +
      `<div class="section-heading"><div><span class="section-kicker">BROWSE BY LAYER</span><h2 id="layers-title">按层浏览</h2></div><p class="section-side">${totalLayers} 层 ${totalCategories} 类，共 ${totalVulns} 个漏洞。点击任意漏洞进入完整讲解与动画演示。</p></div>` +
      `<div class="layer-grid">${layerCards}</div>` +
      `</section>` +

      `<section class="safety-card" aria-labelledby="safety-title">` +
      `<div class="safety-mark" aria-hidden="true"><svg viewBox="0 0 32 32" width="34" height="34" focusable="false"><path d="M16 3 27 7.5v8.2c0 6.7-4.6 11.8-11 14.3C9.6 27.5 5 22.4 5 15.7V7.5z" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="m10.5 15.8 3.6 3.6 7.4-8.3" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>` +
      `<div><span class="section-kicker">SAFE LEARNING</span><h2 id="safety-title">只学防御，不练破坏。</h2><p>${escapeHtml(DATA.meta.safety)}</p><p class="safety-extra">每个演示都使用教学域名（如 demo.example）、占位凭据与模拟数据。终端、浏览器与网络图均为界面演示，不会向任何外部地址发起请求。</p></div>` +
      `</section>` +
      `</div>` +
      `</div>`
    );
  }

  function renderHomeResults() {
    const host = document.getElementById("home-search-results");
    const browse = document.getElementById("home-browse");
    if (!host || !browse) return;

    const q = state.query.trim();
    if (!q) {
      host.hidden = true;
      host.innerHTML = "";
      browse.hidden = false;
      return;
    }

    browse.hidden = true;
    host.hidden = false;

    const ql = norm(q);
    const matches = getSearchMatches(q);
    const cards = matches
      .map((entry) => {
        const vuln = entry.vuln;
        const info = searchInfo(vuln, ql);
        return (
          `<a class="result-card" href="${vulnHref(vuln.id)}">` +
          `<div class="result-top"><span class="result-path"><span aria-hidden="true">${escapeHtml(entry.layer.icon)}</span> ${escapeHtml(entry.layer.name)} / ${escapeHtml(entry.category.name)}</span><span class="sev-badge ${severityClass(vuln.severity)}" aria-label="严重级别：${severityLabel(vuln.severity)}">${severityLabel(vuln.severity)}</span></div>` +
          `<h3 class="result-title">${highlight(vuln.name, q)}</h3>` +
          `<p class="result-en">${highlight(vuln.en, q)}</p>` +
          `<p class="result-summary">${highlight(vuln.summary, q)}</p>` +
          (info.keyword && !info.nameMatch && !info.enMatch
            ? `<p class="result-keyword-hit">关键词命中：${highlight(info.keyword, q)}</p>`
            : "") +
          `<span class="result-cta">查看完整讲解 <span aria-hidden="true">→</span></span>` +
          `</a>`
        );
      })
      .join("");

    host.innerHTML =
      `<div class="section-heading search-heading">` +
      `<div><span class="section-kicker">SEARCH</span><h2>搜索结果</h2></div>` +
      `<p class="section-side search-summary">找到 <strong>${matches.length}</strong> 个漏洞 · 左侧目录已同步筛选${matches.length ? "，点击卡片打开" : ""}</p>` +
      `</div>` +
      (matches.length
        ? `<div class="result-grid">${cards}</div>`
        : `<div class="empty-state"><span class="empty-glyph" aria-hidden="true">🧭</span><h3>没有找到“${escapeHtml(q)}”</h3><p>试试漏洞名称、英文名或关键词，例如 SQL、XSS、越权、供应链、CSRF。</p><button class="btn btn-primary" type="button" data-action="clear-search" data-focus="hero-search">清空搜索，返回全部内容</button></div>`);
  }

  function renderHome() {
    cleanupPlayer();
    view.innerHTML = buildHomeMarkup();
    syncSearchUI();
    renderHomeResults();
    updateSearchStatus();
    document.title = `${DATA.meta.title} · 离线教学版`;
  }

  /* ------------------------------------------------------------------------
     详情页
     ------------------------------------------------------------------------ */

  function attackStepMarkup(step, index) {
    return (
      `<li class="attack-step">` +
      `<span class="attack-index" aria-hidden="true">${pad2(index + 1)}</span>` +
      `<div class="attack-content"><span class="attack-label">步骤 ${index + 1}</span><p>${escapeHtml(step)}</p></div>` +
      `</li>`
    );
  }

  function caseMarkup(caseStudy, index) {
    return (
      `<article class="case-card">` +
      `<div class="case-top"><span class="case-badge">虚构教学案例 ${pad2(index + 1)}</span><span class="case-icon" aria-hidden="true">🧪</span></div>` +
      `<h3>${escapeHtml(caseStudy.title)}</h3>` +
      `<p class="case-scene">${escapeHtml(caseStudy.scene)}</p>` +
      `<div class="case-lesson"><span class="case-lesson-label">带走这个教训</span><p>${escapeHtml(caseStudy.lesson)}</p></div>` +
      `</article>`
    );
  }

  function buildPlayerMarkup(entry) {
    const vuln = entry.vuln;
    const steps = vuln.demo.steps;
    return (
      `<div class="player" data-player role="group" aria-label="分步动画演示器：${escapeHtml(vuln.demo.title)}">` +
      `<div class="player-head">` +
      `<div class="player-title-group">` +
      `<span class="player-kicker"><span class="player-live-dot" aria-hidden="true"></span>VIDEO DEMO</span>` +
      `<h3 class="player-title">${escapeHtml(vuln.demo.title)}</h3>` +
      `</div>` +
      `<div class="player-head-meta"><span class="chip">${steps.length} 步</span><span class="chip">每步 2.5 秒</span></div>` +
      `</div>` +
      `<div class="player-screen" data-player-screen>` +
      `<div class="screen-top">` +
      `<span class="scene-chip"><span class="scene-chip-icon" data-scene-icon aria-hidden="true">💻</span><span data-scene-label>准备</span></span>` +
      `<span class="screen-meta-right"><span class="mode-badge" data-mode>模拟风险</span><span class="step-counter" data-step-counter>STEP 01 / ${pad2(steps.length)}</span></span>` +
      `</div>` +
      `<h4 class="screen-step-title" data-step-title></h4>` +
      `<div class="screen-grid">` +
      `<div class="screen-viz" data-scene-viz></div>` +
      `<div class="screen-io">` +
      `<div class="io-card request"><div class="io-head"><span class="io-label">REQUEST</span><span class="io-dot" aria-hidden="true"></span></div><pre data-request></pre></div>` +
      `<div class="io-card response"><div class="io-head"><span class="io-label">RESPONSE</span><span class="io-dot" aria-hidden="true"></span></div><pre data-response></pre></div>` +
      `</div>` +
      `</div>` +
      `<div class="subtitle-row"><span class="subtitle-badge">CC</span><p class="subtitle-text" data-caption></p></div>` +
      `</div>` +
      `<div class="player-controls">` +
      `<div class="progress-meta"><span>演示进度</span><span data-progress-label>01 / ${pad2(steps.length)}</span></div>` +
      `<div class="progress-track" data-progress role="progressbar" tabindex="0" aria-label="演示进度" aria-valuemin="1" aria-valuemax="${steps.length}" aria-valuenow="1">` +
      steps
        .map(
          (_, index) =>
            `<span class="progress-seg" data-progress-seg="${index}"><span class="progress-seg-fill"></span></span>`
        )
        .join("") +
      `</div>` +
      `<div class="control-row">` +
      `<div class="transport">` +
      `<button class="control-btn" type="button" data-player-prev aria-label="上一步" disabled><svg viewBox="0 0 24 24" width="19" height="19" aria-hidden="true" focusable="false"><path d="m14.5 6-6 6 6 6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></button>` +
      `<button class="play-btn" type="button" data-player-play aria-label="播放自动演示"><span class="play-icon" data-play-icon aria-hidden="true">▶</span><span data-play-label>播放</span></button>` +
      `<button class="control-btn" type="button" data-player-next aria-label="下一步"><svg viewBox="0 0 24 24" width="19" height="19" aria-hidden="true" focusable="false"><path d="m9.5 6 6 6-6 6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></button>` +
      `</div>` +
      `<div class="control-secondary">` +
      `<span class="step-status">步骤 <strong data-step-current>1</strong> / ${steps.length}</span>` +
      `<label class="auto-switch" title="开启后，播放器进入视野会自动开始；关闭后需要手动点击播放">` +
      `<span class="auto-label">自动播放</span>` +
      `<input class="switch-input" type="checkbox" data-player-auto${state.autoPlay ? " checked" : ""}>` +
      `<span class="switch-track" aria-hidden="true"></span>` +
      `</label>` +
      `</div>` +
      `</div>` +
      `</div>` +
      `<div class="player-notes">` +
      `<div class="note-card"><span class="note-label"><span aria-hidden="true">◈</span> 步骤说明</span><p data-highlight></p></div>` +
      `<div class="note-card note-risk"><span class="note-label"><span aria-hidden="true">⚠</span> 风险提示</span><p data-risk></p></div>` +
      `</div>` +
      `<div class="player-footnote"><span><kbd>Space</kbd> 播放 / 暂停</span><span><kbd>←</kbd><kbd>→</kbd> 切换步骤</span><span>自动播放时每 2.5 秒推进一步</span></div>` +
      `</div>`
    );
  }

  function buildDetailMarkup(entry) {
    const vuln = entry.vuln;
    const layer = entry.layer;
    const category = entry.category;
    const steps = vuln.demo.steps;
    const prev = vulnEntries[(entry.index - 1 + totalVulns) % totalVulns];
    const next = vulnEntries[(entry.index + 1) % totalVulns];
    const severity = severityClass(vuln.severity);
    const label = severityLabel(vuln.severity);
    const keywords = (vuln.keywords || [])
      .map((keyword) => `<span class="keyword">${escapeHtml(keyword)}</span>`)
      .join("");

    return (
      `<div class="page detail-page">` +
      `<nav class="breadcrumb" aria-label="面包屑">` +
      `<a href="#/">首页</a>` +
      `<span class="crumb-sep" aria-hidden="true">›</span>` +
      `<span class="crumb-item"><span aria-hidden="true">${escapeHtml(layer.icon)}</span> ${escapeHtml(layer.name)}</span>` +
      `<span class="crumb-sep" aria-hidden="true">›</span>` +
      `<span class="crumb-item"><span aria-hidden="true">${escapeHtml(category.icon)}</span> ${escapeHtml(category.name)}</span>` +
      `<span class="crumb-sep" aria-hidden="true">›</span>` +
      `<span class="crumb-current" aria-current="page">${escapeHtml(vuln.name)}</span>` +
      `</nav>` +

      `<header class="detail-hero">` +
      `<div class="detail-hero-copy">` +
      `<div class="detail-tags">` +
      `<span class="layer-chip"><span aria-hidden="true">${escapeHtml(layer.icon)}</span> ${escapeHtml(layer.name)} <span class="chip-sep">/</span> ${escapeHtml(category.name)}</span>` +
      `<span class="severity-badge ${severity}"><span class="sev-dot ${severity}" aria-hidden="true"></span>严重级别：${label}</span>` +
      `</div>` +
      `<h1 class="detail-title"><span class="detail-title-main">${escapeHtml(vuln.name)}</span><span class="detail-title-en">${escapeHtml(vuln.en)}</span></h1>` +
      `<p class="detail-summary">${escapeHtml(vuln.summary)}</p>` +
      `<div class="keyword-row" aria-label="关键词">${keywords}</div>` +
      `</div>` +
      `<aside class="detail-facts" aria-label="漏洞信息">` +
      `<div class="fact-row"><span>严重级别</span><strong class="fact-severity ${severity}">${label}</strong></div>` +
      `<div class="fact-row"><span>所属层级</span><strong>${escapeHtml(layer.name)}</strong></div>` +
      `<div class="fact-row"><span>知识分类</span><strong>${escapeHtml(category.name)}</strong></div>` +
      `<div class="fact-row"><span>演示步骤</span><strong>${steps.length} 步</strong></div>` +
      `<div class="fact-row"><span>自动节奏</span><strong>2.5 秒 / 步</strong></div>` +
      `<button class="btn btn-primary fact-cta" type="button" data-scroll-to="demo"><span aria-hidden="true">▶</span> 观看视频演示</button>` +
      `</aside>` +
      `</header>` +

      `<section class="detail-section demo-section" id="demo" aria-labelledby="demo-heading">` +
      `<div class="section-heading"><div><span class="section-kicker">WATCH</span><h2 id="demo-heading">视频演示</h2></div><p class="section-side">分步动画演示器 · 可以暂停、步进，也可以让每一步自动播放 2.5 秒后前进。</p></div>` +
      buildPlayerMarkup(entry) +
      `</section>` +

      `<section class="detail-section" id="principle" aria-labelledby="principle-heading">` +
      `<div class="section-heading"><div><span class="section-kicker">01 · PRINCIPLE</span><h2 id="principle-heading">原理</h2></div><p class="section-side">先理解边界在哪里被打破，再谈防御。</p></div>` +
      `<div class="principle-card"><span class="principle-mark" aria-hidden="true">“</span><div>${paragraphs(vuln.principle, "principle-text")}</div></div>` +
      `</section>` +

      `<section class="detail-section" id="attack-steps" aria-labelledby="attack-heading">` +
      `<div class="section-heading"><div><span class="section-kicker">02 · ATTACK PATH</span><h2 id="attack-heading">攻击步骤</h2></div><p class="section-side">从防御视角拆解风险形成过程，仅用于识别与沟通。</p></div>` +
      `<div class="scope-note"><span class="scope-icon" aria-hidden="true">🧪</span><p>下面是从防御与教学视角整理的概念链路，不提供针对真实目标的实施细节。请在授权靶场或纯模拟环境中理解风险。</p></div>` +
      `<ol class="attack-timeline">${vuln.attackSteps.map(attackStepMarkup).join("")}</ol>` +
      `</section>` +

      `<section class="detail-section" id="cases" aria-labelledby="cases-heading">` +
      `<div class="section-heading"><div><span class="section-kicker">03 · CASE FILES</span><h2 id="cases-heading">案例卡片</h2></div><p class="section-side">以下角色、站点与事件均为虚构，仅用于教学讨论。</p></div>` +
      `<div class="case-grid">${vuln.caseStudies.map(caseMarkup).join("")}</div>` +
      `</section>` +

      `<section class="detail-section" id="impact" aria-labelledby="impact-heading">` +
      `<div class="section-heading"><div><span class="section-kicker">04 · IMPACT</span><h2 id="impact-heading">危害</h2></div><p class="section-side">不只看“能不能进”，还要看进去之后影响什么。</p></div>` +
      `<div class="impact-card"><span class="impact-icon" aria-hidden="true">⚠</span><div><span class="impact-label">影响面</span><p>${escapeHtml(vuln.impact)}</p></div></div>` +
      `</section>` +

      `<section class="detail-section" id="defenses" aria-labelledby="defenses-heading">` +
      `<div class="section-heading"><div><span class="section-kicker">05 · DEFENSES</span><h2 id="defenses-heading">防御清单</h2></div><p class="section-side">尽量落到具体动作：谁能改、改哪里、怎么验证。</p></div>` +
      `<ul class="defense-list">` +
      vuln.defenses
        .map(
          (defense) =>
            `<li><span class="defense-check" aria-hidden="true">✓</span><span>${escapeHtml(defense)}</span></li>`
        )
        .join("") +
      `</ul>` +
      `</section>` +

      `<nav class="vuln-nav" aria-label="上一个与下一个漏洞">` +
      `<a class="vuln-nav-link prev" href="${vulnHref(prev.vuln.id)}" rel="prev" aria-label="上一漏洞：${escapeHtml(prev.vuln.name)}"><span class="vuln-nav-dir"><span aria-hidden="true">←</span> 上一漏洞</span><strong>${escapeHtml(prev.vuln.name)}</strong><span class="vuln-nav-en">${escapeHtml(prev.vuln.en)}</span></a>` +
      `<div class="vuln-nav-center"><span class="nav-count">${pad2(entry.index + 1)} / ${pad2(totalVulns)}</span><span>按目录顺序循环</span></div>` +
      `<a class="vuln-nav-link next" href="${vulnHref(next.vuln.id)}" rel="next" aria-label="下一漏洞：${escapeHtml(next.vuln.name)}"><span class="vuln-nav-dir">下一漏洞 <span aria-hidden="true">→</span></span><strong>${escapeHtml(next.vuln.name)}</strong><span class="vuln-nav-en">${escapeHtml(next.vuln.en)}</span></a>` +
      `</nav>` +
      `</div>`
    );
  }

  function renderDetail(entry) {
    cleanupPlayer();
    view.innerHTML = buildDetailMarkup(entry);
    setupPlayer(entry.vuln);
    document.title = `${entry.vuln.name} · ${DATA.meta.title}`;
  }

  /* ------------------------------------------------------------------------
     目录树与移动端抽屉
     ------------------------------------------------------------------------ */

  function openSidebar() {
    if (!isMobile()) return;
    state.sidebarOpen = true;
    els.body.classList.add("drawer-open");
    if (els.overlay) {
      els.overlay.classList.add("is-visible");
      els.overlay.setAttribute("aria-hidden", "false");
    }
    if (els.sidebar) {
      els.sidebar.inert = false;
      els.sidebar.removeAttribute("aria-hidden");
    }
    if (els.main) els.main.inert = true;
    if (els.menuToggle) {
      els.menuToggle.setAttribute("aria-expanded", "true");
      els.menuToggle.setAttribute("aria-label", "关闭学习目录");
    }
    window.requestAnimationFrame(() => focusWithoutScroll(els.sidebarClose));
  }

  function closeSidebar(options) {
    const settings = options || {};
    const wasOpen = state.sidebarOpen;
    state.sidebarOpen = false;
    els.body.classList.remove("drawer-open");
    if (els.overlay) {
      els.overlay.classList.remove("is-visible");
      els.overlay.setAttribute("aria-hidden", "true");
    }
    if (els.sidebar) {
      els.sidebar.inert = isMobile();
      if (isMobile()) els.sidebar.setAttribute("aria-hidden", "true");
      else els.sidebar.removeAttribute("aria-hidden");
    }
    if (els.main) els.main.inert = false;
    if (els.menuToggle) {
      els.menuToggle.setAttribute("aria-expanded", "false");
      els.menuToggle.setAttribute("aria-label", "打开学习目录");
    }
    if (wasOpen && settings.restoreFocus !== false) {
      focusWithoutScroll(els.menuToggle);
    }
  }

  /* ------------------------------------------------------------------------
     分步动画演示器
     ------------------------------------------------------------------------ */

  function appendTerminalLines(target, text, compact) {
    String(text == null ? "" : text)
      .split("\n")
      .forEach((raw) => {
        const line = document.createElement("div");
        line.className = "term-line";
        let body = raw;
        let prefix = "";

        if (raw.startsWith("▶")) {
          line.classList.add("is-active");
          prefix = "▸";
          body = raw.replace(/^▶\s?/, "");
        } else if (raw.startsWith("!")) {
          line.classList.add("is-danger");
          prefix = "!";
          body = raw.replace(/^!\s?/, "");
        } else if (raw.startsWith("✓")) {
          line.classList.add("is-ok");
          prefix = "✓";
          body = raw.replace(/^✓\s?/, "");
        } else if (raw.startsWith("$")) {
          line.classList.add("is-prompt");
          prefix = "$";
          body = raw.replace(/^\$\s?/, "");
        } else if (raw.startsWith(">")) {
          line.classList.add("is-out");
          prefix = "›";
          body = raw.replace(/^>\s?/, "");
        }

        if (compact) line.classList.add("is-compact");
        if (!body) body = " ";

        if (prefix) {
          const prefixEl = document.createElement("span");
          prefixEl.className = "term-prefix";
          prefixEl.setAttribute("aria-hidden", "true");
          prefixEl.textContent = prefix;
          line.appendChild(prefixEl);
        }

        const contentEl = document.createElement("span");
        contentEl.className = "term-content";
        contentEl.textContent = body;
        line.appendChild(contentEl);
        target.appendChild(line);
      });
  }

  function browserAddress(request) {
    const firstLine = String(request || "").split("\n")[0].trim();
    const match = firstLine.match(/^(?:GET|POST|PUT|PATCH|DELETE)\s+(\S+)/i);
    if (!match) return "https://demo.example/";
    const target = match[1];
    if (/^https?:\/\//i.test(target)) {
      try {
        const parsed = new URL(target);
        return parsed.origin + parsed.pathname + (parsed.search || "");
      } catch (error) {
        return target;
      }
    }
    return "https://demo.example" + (target.startsWith("/") ? target : "/" + target);
  }

  function buildWindowChrome(kind, addressText) {
    const bar = document.createElement("div");
    bar.className = "viz-bar";
    const dots = document.createElement("span");
    dots.className = "viz-dots";
    dots.setAttribute("aria-hidden", "true");
    dots.innerHTML = "<i></i><i></i><i></i>";
    bar.appendChild(dots);

    if (kind === "browser") {
      const address = document.createElement("span");
      address.className = "viz-address";
      const lock = document.createElement("span");
      lock.className = "viz-lock";
      lock.setAttribute("aria-hidden", "true");
      lock.textContent = "▣";
      const label = document.createElement("span");
      label.textContent = addressText || "https://demo.example/";
      address.appendChild(lock);
      address.appendChild(label);
      bar.appendChild(address);
    } else {
      const title = document.createElement("span");
      title.className = "viz-title";
      title.textContent = "terminal — 教学沙盒";
      bar.appendChild(title);
    }

    const stateLabel = document.createElement("span");
    stateLabel.className = "viz-state";
    stateLabel.textContent = "SIMULATED";
    bar.appendChild(stateLabel);
    return bar;
  }

  function buildTerminalWindow(step, compact, asBrowser) {
    const windowEl = document.createElement("div");
    windowEl.className = "viz-window " + (asBrowser ? "browser-window" : "terminal-window");
    windowEl.appendChild(
      buildWindowChrome(asBrowser ? "browser" : "terminal", asBrowser ? browserAddress(step.request) : "")
    );

    const body = document.createElement("div");
    body.className = asBrowser ? "viz-body browser-body" : "viz-body terminal-body";
    if (asBrowser) {
      const toolbar = document.createElement("div");
      toolbar.className = "browser-toolbar";
      const pageLabel = document.createElement("span");
      pageLabel.textContent = "教学演示页面";
      const status = document.createElement("span");
      status.className = "browser-sim";
      status.textContent = "● SIMULATED";
      toolbar.appendChild(pageLabel);
      toolbar.appendChild(status);
      body.appendChild(toolbar);

      const page = document.createElement("div");
      page.className = "browser-page";
      appendTerminalLines(page, step.terminal, Boolean(compact));
      body.appendChild(page);
    } else {
      appendTerminalLines(body, step.terminal, Boolean(compact));
    }

    windowEl.appendChild(body);
    return windowEl;
  }

  function buildNetworkMap() {
    const wrap = document.createElement("div");
    wrap.className = "network-map";
    wrap.setAttribute("aria-hidden", "true");
    wrap.innerHTML =
      `<div class="netmap-caption"><span class="netmap-pulse"></span>模拟流量路径</div>` +
      `<div class="netmap-row">` +
      `<div class="net-node"><span class="net-node-icon">🧑‍💻</span><span class="net-node-label">客户端</span></div>` +
      `<div class="net-link"><span class="net-packet packet-a"></span><span class="net-packet packet-b"></span></div>` +
      `<div class="net-node net-node-mid"><span class="net-node-icon">🛰️</span><span class="net-node-label">网络节点</span></div>` +
      `<div class="net-link"><span class="net-packet packet-a"></span><span class="net-packet packet-b"></span></div>` +
      `<div class="net-node"><span class="net-node-icon">🖥️</span><span class="net-node-label">服务端</span></div>` +
      `</div>` +
      `<div class="netmap-legend"><span class="legend-request">请求</span><span class="legend-response">响应</span></div>`;
    return wrap;
  }

  function buildSceneVisual(step, type) {
    if (type === "browser") {
      return buildTerminalWindow(step, false, true);
    }
    if (type === "network") {
      const wrap = document.createElement("div");
      wrap.className = "network-scene";
      wrap.appendChild(buildNetworkMap());
      const terminal = buildTerminalWindow(step, true, false);
      terminal.classList.add("network-terminal");
      wrap.appendChild(terminal);
      return wrap;
    }
    return buildTerminalWindow(step, false, false);
  }

  function setupPlayer(vuln) {
    const root = document.querySelector("[data-player]");
    if (!root) return;

    const steps = vuln.demo.steps;
    const refs = {
      screen: root.querySelector("[data-player-screen]"),
      sceneIcon: root.querySelector("[data-scene-icon]"),
      sceneLabel: root.querySelector("[data-scene-label]"),
      mode: root.querySelector("[data-mode]"),
      stepCounter: root.querySelector("[data-step-counter]"),
      stepTitle: root.querySelector("[data-step-title]"),
      viz: root.querySelector("[data-scene-viz]"),
      request: root.querySelector("[data-request]"),
      response: root.querySelector("[data-response]"),
      caption: root.querySelector("[data-caption]"),
      progress: root.querySelector("[data-progress]"),
      progressLabel: root.querySelector("[data-progress-label]"),
      progressSegs: Array.from(root.querySelectorAll("[data-progress-seg]")),
      prev: root.querySelector("[data-player-prev]"),
      play: root.querySelector("[data-player-play]"),
      next: root.querySelector("[data-player-next]"),
      playIcon: root.querySelector("[data-play-icon]"),
      playLabel: root.querySelector("[data-play-label]"),
      stepCurrent: root.querySelector("[data-step-current]"),
      auto: root.querySelector("[data-player-auto]"),
      highlight: root.querySelector("[data-highlight]"),
      risk: root.querySelector("[data-risk]")
    };

    let index = 0;
    let elapsed = 0;
    let playing = false;
    let timer = null;
    let raf = null;
    let startedAt = 0;
    let destroyed = false;
    let hasAutoStarted = false;
    let observer = null;

    function updateProgress() {
      if (!refs.progressSegs.length) return;
      refs.progressSegs.forEach((segment, segmentIndex) => {
        let percent = 0;
        if (segmentIndex < index) percent = 100;
        else if (segmentIndex === index) {
          percent = Math.max(0, Math.min(100, (elapsed / AUTOPLAY_MS) * 100));
        }
        const fill = segment.firstElementChild;
        if (fill) fill.style.width = percent + "%";
        segment.classList.toggle("is-done", percent >= 100);
        segment.classList.toggle("is-current", segmentIndex === index);
      });
    }

    function updateTransport() {
      const atEnd = index === steps.length - 1 && elapsed >= AUTOPLAY_MS;
      root.classList.toggle("is-playing", playing);
      if (refs.prev) refs.prev.disabled = index === 0;
      if (refs.next) refs.next.disabled = index === steps.length - 1;

      if (refs.playIcon) {
        refs.playIcon.textContent = playing ? "❚❚" : atEnd ? "↻" : "▶";
      }
      if (refs.playLabel) {
        refs.playLabel.textContent = playing ? "暂停" : atEnd ? "重播" : "播放";
      }
      if (refs.play) {
        refs.play.setAttribute(
          "aria-label",
          playing ? "暂停自动演示" : atEnd ? "重新播放演示" : "播放自动演示"
        );
      }
    }

    function renderCurrent() {
      if (!steps.length) return;
      const step = steps[index];
      const type = sceneType(step.scene);
      const isDefense = index === steps.length - 1;

      root.dataset.scene = type;
      root.classList.toggle("is-defense", isDefense);
      if (refs.screen) refs.screen.classList.toggle("is-defense", isDefense);
      if (refs.sceneIcon) refs.sceneIcon.textContent = sceneIcon(type);
      if (refs.sceneLabel) refs.sceneLabel.textContent = step.scene;
      if (refs.mode) {
        refs.mode.textContent = isDefense ? "防御生效" : "模拟风险";
        refs.mode.classList.toggle("is-defense", isDefense);
      }
      if (refs.stepCounter) {
        refs.stepCounter.textContent = `STEP ${pad2(index + 1)} / ${pad2(steps.length)}`;
      }
      if (refs.stepTitle) refs.stepTitle.textContent = step.title;
      if (refs.viz) refs.viz.replaceChildren(buildSceneVisual(step, type));
      if (refs.request) refs.request.textContent = step.request || "—";
      if (refs.response) refs.response.textContent = step.response || "—";
      if (refs.caption) refs.caption.textContent = step.caption || "";
      if (refs.highlight) refs.highlight.textContent = step.highlight || "";
      if (refs.risk) refs.risk.textContent = step.risk || "";
      if (refs.progressLabel) {
        refs.progressLabel.textContent = `${pad2(index + 1)} / ${pad2(steps.length)}`;
      }
      if (refs.stepCurrent) refs.stepCurrent.textContent = String(index + 1);
      if (refs.progress) {
        refs.progress.setAttribute("aria-valuenow", String(index + 1));
        refs.progress.setAttribute(
          "aria-valuetext",
          `第 ${index + 1} 步，共 ${steps.length} 步：${step.title}`
        );
      }

      root.classList.remove("is-entering");
      // 读取一次布局，让每一步切换都重新触发过渡动画。
      void root.offsetWidth;
      root.classList.add("is-entering");

      updateProgress();
      updateTransport();
    }

    function clearTimers() {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
      if (raf !== null) {
        window.cancelAnimationFrame(raf);
        raf = null;
      }
    }

    function frame(now) {
      if (!playing || destroyed) return;
      elapsed = Math.min(AUTOPLAY_MS, now - startedAt);
      updateProgress();
      if (elapsed < AUTOPLAY_MS) {
        raf = window.requestAnimationFrame(frame);
      } else {
        raf = null;
      }
    }

    function startTimer() {
      clearTimers();
      startedAt = performance.now() - elapsed;
      timer = window.setTimeout(onStepElapsed, Math.max(0, AUTOPLAY_MS - elapsed));
      raf = window.requestAnimationFrame(frame);
    }

    function onStepElapsed() {
      if (destroyed || !playing) return;
      timer = null;
      if (index < steps.length - 1) {
        index += 1;
        elapsed = 0;
        renderCurrent();
        startTimer();
      } else {
        elapsed = AUTOPLAY_MS;
        playing = false;
        clearTimers();
        updateProgress();
        updateTransport();
        root.classList.remove("is-playing");
      }
    }

    function play() {
      if (destroyed || playing || !steps.length) return;
      if (index === steps.length - 1 && elapsed >= AUTOPLAY_MS) {
        index = 0;
        elapsed = 0;
        playing = true;
        renderCurrent();
      } else {
        playing = true;
        updateTransport();
        updateProgress();
      }
      hasAutoStarted = true;
      if (observer) {
        observer.disconnect();
        observer = null;
      }
      startTimer();
    }

    function pause() {
      if (!playing) return;
      elapsed = Math.min(AUTOPLAY_MS, performance.now() - startedAt);
      playing = false;
      clearTimers();
      updateProgress();
      updateTransport();
    }

    function goTo(target) {
      if (target < 0 || target >= steps.length) return;
      index = target;
      elapsed = 0;
      renderCurrent();
      if (playing) startTimer();
    }

    function next() {
      if (index >= steps.length - 1) return;
      index += 1;
      elapsed = 0;
      renderCurrent();
      if (playing) startTimer();
    }

    function previous() {
      if (index <= 0) return;
      index -= 1;
      elapsed = 0;
      renderCurrent();
      if (playing) startTimer();
    }

    function togglePlay() {
      if (playing) pause();
      else play();
    }

    function seekFromPointer(event) {
      if (!refs.progress) return;
      const rect = refs.progress.getBoundingClientRect();
      if (!rect.width) return;
      const ratio = Math.min(0.9999, Math.max(0, (event.clientX - rect.left) / rect.width));
      const target = Math.floor(ratio * steps.length);
      goTo(target);
    }

    function handleKeydown(event) {
      if (event.altKey || event.ctrlKey || event.metaKey) return;
      const target = event.target;
      const tag = target && target.tagName ? target.tagName : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (target && target.closest && target.closest("button") && (event.key === " " || event.key === "Enter")) {
        return;
      }

      if (event.key === " " || event.code === "Space") {
        event.preventDefault();
        togglePlay();
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        next();
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        previous();
      } else if (event.key === "Home") {
        event.preventDefault();
        goTo(0);
      } else if (event.key === "End") {
        event.preventDefault();
        goTo(steps.length - 1);
      }
    }

    if (refs.play) refs.play.addEventListener("click", togglePlay);
    if (refs.prev) refs.prev.addEventListener("click", previous);
    if (refs.next) refs.next.addEventListener("click", next);
    if (refs.progress) refs.progress.addEventListener("click", seekFromPointer);
    if (refs.auto) {
      refs.auto.addEventListener("change", () => {
        state.autoPlay = refs.auto.checked;
        if (!state.autoPlay) {
          pause();
        } else {
          play();
        }
      });
    }
    root.addEventListener("keydown", handleKeydown);

    renderCurrent();

    if (state.autoPlay) {
      if (typeof window.IntersectionObserver === "function") {
        observer = new window.IntersectionObserver(
          (entries) => {
            if (destroyed || !state.autoPlay || hasAutoStarted) return;
            const visible = entries.some((entry) => entry.isIntersecting);
            if (visible) {
              hasAutoStarted = true;
              observer.disconnect();
              observer = null;
              play();
            }
          },
          { threshold: 0.15 }
        );
        observer.observe(root);
      } else {
        hasAutoStarted = true;
        window.setTimeout(() => {
          if (!destroyed) play();
        }, 700);
      }
    }

    state.player = {
      destroy() {
        destroyed = true;
        playing = false;
        clearTimers();
        if (observer) {
          observer.disconnect();
          observer = null;
        }
        root.removeEventListener("keydown", handleKeydown);
      }
    };
  }

  function cleanupPlayer() {
    if (state.player) {
      state.player.destroy();
      state.player = null;
    }
  }

  /* ------------------------------------------------------------------------
     路由
     ------------------------------------------------------------------------ */

  function parseHash() {
    const hash = window.location.hash;
    if (!hash || hash === "#" || hash === "#/") {
      return {
        route: { name: "home" },
        canonical: hash !== "#/",
        invalid: false
      };
    }

    if (!hash.startsWith("#/")) {
      return {
        route: { name: "home" },
        canonical: true,
        invalid: true
      };
    }

    const path = hash.slice(2);
    if (!path) {
      return { route: { name: "home" }, canonical: false, invalid: false };
    }

    const parts = path.split("/");
    if (parts.length === 2 && parts[0] === "vuln" && parts[1]) {
      let id = "";
      try {
        id = decodeURIComponent(parts[1]);
      } catch (error) {
        id = "";
      }
      if (vulnById.has(id)) {
        return {
          route: { name: "detail", id },
          canonical: false,
          invalid: false
        };
      }
    }

    return {
      route: { name: "home" },
      canonical: true,
      invalid: true
    };
  }

  function handleRoute() {
    const parsed = parseHash();
    if (parsed.canonical) {
      window.history.replaceState(null, "", "#/");
    }

    cleanupPlayer();
    state.route = parsed.route;

    if (state.route.name === "detail") {
      const entry = vulnById.get(state.route.id);
      state.openLayers.add(entry.layer.id);
      state.openCategories.add(entry.category.id);
    }

    closeSidebar({ restoreFocus: false });
    renderCatalog();

    if (state.route.name === "detail") {
      const entry = vulnById.get(state.route.id);
      renderDetail(entry);
      announce(`已打开漏洞：${entry.vuln.name}`);
    } else {
      renderHome();
      announce(parsed.invalid ? "未找到该页面，已返回首页。" : "已返回首页。");
    }

    if (els.navHome) {
      const isHome = state.route.name === "home";
      els.navHome.classList.toggle("is-active", isHome);
      if (isHome) els.navHome.setAttribute("aria-current", "page");
      else els.navHome.removeAttribute("aria-current");
    }

    window.scrollTo(0, 0);
    window.requestAnimationFrame(() => focusWithoutScroll(els.main));
  }

  /* ------------------------------------------------------------------------
     全局事件
     ------------------------------------------------------------------------ */

  function handleViewClick(event) {
    const scrollTarget = event.target.closest("[data-scroll-to]");
    if (scrollTarget) {
      const target = document.getElementById(scrollTarget.getAttribute("data-scroll-to"));
      if (target) {
        target.scrollIntoView({
          behavior: prefersReducedMotion ? "auto" : "smooth",
          block: "start"
        });
      }
      return;
    }

    const clearButton = event.target.closest('[data-action="clear-search"]');
    if (clearButton) {
      event.preventDefault();
      clearSearch(clearButton.getAttribute("data-focus") || "global-search");
      return;
    }

    const example = event.target.closest("[data-search-example]");
    if (example) {
      const term = example.getAttribute("data-search-example") || "";
      setQuery(term, "example");
      const heroInput = document.getElementById("hero-search");
      if (heroInput) {
        focusWithoutScroll(heroInput);
        if (typeof heroInput.select === "function") heroInput.select();
      }
    }
  }

  function init() {
    if (els.footerSafety) els.footerSafety.textContent = DATA.meta.safety;
    if (els.footerVersion) els.footerVersion.textContent = `漏洞手册 v${DATA.meta.version}`;

    closeSidebar({ restoreFocus: false });

    els.globalSearch.addEventListener("input", (event) => {
      setQuery(event.target.value, "global");
    });
    els.globalSearch.addEventListener("keydown", handleSearchKeydown);
    if (els.globalClear) {
      els.globalClear.addEventListener("click", () => clearSearch("global-search"));
    }

    els.view.addEventListener("input", (event) => {
      if (event.target && event.target.id === "hero-search") {
        setQuery(event.target.value, "hero");
      }
    });
    els.view.addEventListener("keydown", (event) => {
      if (event.target && event.target.id === "hero-search") {
        handleSearchKeydown(event);
      }
    });
    els.view.addEventListener("click", handleViewClick);

    if (els.catalog) {
      els.catalog.addEventListener("click", handleCatalogClick);
      els.catalog.addEventListener("keydown", handleCatalogKeydown);
    }

    if (els.menuToggle) {
      els.menuToggle.addEventListener("click", () => {
        if (state.sidebarOpen) closeSidebar({ restoreFocus: true });
        else openSidebar();
      });
    }
    if (els.sidebarClose) {
      els.sidebarClose.addEventListener("click", () => closeSidebar({ restoreFocus: true }));
    }
    if (els.overlay) {
      els.overlay.addEventListener("click", () => closeSidebar({ restoreFocus: true }));
    }

    if (els.sidebar) {
      els.sidebar.addEventListener("click", (event) => {
        const link = event.target.closest('a[href^="#/"]');
        if (link && state.sidebarOpen) closeSidebar({ restoreFocus: true });
      });
    }

    document.addEventListener("keydown", (event) => {
      if (event.defaultPrevented) return;
      const target = event.target;
      const tag = target && target.tagName ? target.tagName : "";
      const isTyping =
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        (target && target.isContentEditable);

      if (event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && !isTyping) {
        event.preventDefault();
        focusSearch("global-search");
      } else if (event.key === "Escape" && state.sidebarOpen) {
        event.preventDefault();
        closeSidebar({ restoreFocus: true });
      }
    });

    window.addEventListener("hashchange", handleRoute);
    if (typeof mobileMedia.addEventListener === "function") {
      mobileMedia.addEventListener("change", () => closeSidebar({ restoreFocus: false }));
    }

    const skipLink = document.getElementById("skip-link");
    if (skipLink) {
      skipLink.addEventListener("click", (event) => {
        event.preventDefault();
        focusWithoutScroll(els.main);
      });
    }

    syncSearchUI();
    handleRoute();
  }

  init();
})();
