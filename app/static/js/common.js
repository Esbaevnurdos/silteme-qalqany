/**
 * Shared safe DOM helpers, risk badge builders, and feedback submission for «Сілтеме Қалқаны».
 * All untrusted text is always rendered via textContent (never innerHTML).
 */
(function () {
  "use strict";

  const RISK_ICONS = {
    low: "✓",
    suspicious: "⚠",
    high: "⛔",
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function createRiskBadge(level, labelKk, small) {
    const safeLevel = level === "high" || level === "suspicious" ? level : "low";
    const cls = `risk-badge risk-${safeLevel}` + (small ? " risk-badge-sm" : "");
    const badge = el("span", cls);
    const icon = el("span", "risk-icon", RISK_ICONS[safeLevel] || "•");
    icon.setAttribute("aria-hidden", "true");
    badge.appendChild(icon);
    badge.appendChild(el("span", "", labelKk || safeLevel));
    return badge;
  }

  function createContributionsList(explanations, mode) {
    const wrap = el("div", "reasons-block");
    wrap.appendChild(
      el(
        "h4",
        "reasons-title",
        mode === "email"
          ? "Нәтижеге әсер еткен негізгі сөздер мен тіркестер (модель үлесі):"
          : "Нәтижеге әсер еткен негізгі белгілер (модель үлесі):"
      )
    );

    if (!Array.isArray(explanations) || explanations.length === 0) {
      wrap.appendChild(
        el(
          "p",
          "eval-meta-line",
          mode === "email"
            ? "Мәтінде модель сөздігіне сәйкес келетін айқын кілт сөздер аз болды."
            : "Модель үлесі бойынша қосымша белгілер табылмады."
        )
      );
      return wrap;
    }

    const ul = el("ul", "contrib-list");
    explanations.forEach((item) => {
      const li = el("li", "contrib-item");
      const main = el("div", "contrib-main");

      if (mode === "email") {
        main.appendChild(el("strong", "", `«${item.term}»`));
      } else {
        main.appendChild(el("strong", "", item.label_kk || item.feature));
        main.appendChild(el("span", "contrib-val", item.value_display));
      }

      const sign = Number(item.contribution) >= 0 ? "+" : "";
      const deltaCls =
        item.direction === "risk_up" ? "contrib-delta risk-up" : "contrib-delta risk-down";
      const deltaText = `${item.direction_label_kk} (${sign}${Number(item.contribution).toFixed(2)})`;
      const delta = el("span", deltaCls, deltaText);

      li.appendChild(main);
      li.appendChild(delta);
      ul.appendChild(li);
    });

    wrap.appendChild(ul);
    return wrap;
  }

  function createInlineFeedbackBar(scanId, targetComponent, domainHint) {
    const bar = el("div", "feedback-inline-bar");
    bar.appendChild(el("span", "", "Нәтиже қате сияқты ма?"));

    const fpBtn = el("button", "btn btn-ghost btn-sm", "Жалған дабыл туралы хабарлау");
    fpBtn.type = "button";
    const fnBtn = el("button", "btn btn-ghost btn-sm", "Өткізіп алған фишингті хабарлау");
    fnBtn.type = "button";
    const statusSpan = el("span", "meta-kv-label", "");

    async function sendReport(reportType) {
      fpBtn.disabled = true;
      fnBtn.disabled = true;
      try {
        const res = await fetch("/api/feedback", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            scan_id: scanId,
            target_component: targetComponent,
            report_type: reportType,
            domain_hint: domainHint || null,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "Кері байланысты жіберу сәтсіз аяқталды.");
        }
        statusSpan.textContent = data.message_kk || "Кері байланыс сақталды.";
      } catch (err) {
        statusSpan.textContent = err.message;
        fpBtn.disabled = false;
        fnBtn.disabled = false;
      }
    }

    fpBtn.addEventListener("click", () => sendReport("false_positive"));
    fnBtn.addEventListener("click", () => sendReport("missed_phishing"));

    bar.appendChild(fpBtn);
    bar.appendChild(fnBtn);
    bar.appendChild(statusSpan);
    return bar;
  }

  function renderURLResultCard(result, options) {
    const opts = options || {};
    const safeLevel =
      result.risk_level === "high" || result.risk_level === "suspicious"
        ? result.risk_level
        : "low";

    const card = el("article", `result-card risk-${safeLevel}`);

    // Top row: risk label, probability, demo badge
    const topRow = el("div", "result-top-row");
    const leftGroup = el("div", "contrib-main");
    leftGroup.appendChild(createRiskBadge(safeLevel, result.risk_label_kk, false));
    leftGroup.appendChild(
      el("span", "score-pill", `Фишинг ықтималдығы: ${result.risk_percent}%`)
    );
    if (result.is_demo_data) {
      leftGroup.appendChild(el("span", "demo-data-pill", "Демонстрациялық деректер"));
    }
    topRow.appendChild(leftGroup);

    if (opts.indexLabel) {
      topRow.appendChild(el("span", "meta-tag", opts.indexLabel));
    }
    card.appendChild(topRow);

    // Optional email HTML link signals (visible-domain mismatch / generic button domain reveal)
    if (result.visible_domain_mismatch) {
      const warn = el("div", "signal-banner mismatch");
      warn.appendChild(el("strong", "", "Домен сәйкессіздігі анықталды! "));
      warn.appendChild(
        document.createTextNode(
          `Көрінетін мәтін «${result.visible_label || result.claimed_domain}» (${result.claimed_registrable_domain || result.claimed_domain}) доменін көрсетеді, бірақ нақты сілтеме «${result.registrable_domain || result.hostname}» доменіне бағытталған.`
        )
      );
      card.appendChild(warn);
    } else if (result.source_kind === "html" && result.is_generic_label) {
      const info = el("div", "signal-banner generic");
      info.appendChild(el("strong", "", "Жалпы түйме/мәтін астындағы нақты домен: "));
      info.appendChild(
        document.createTextNode(
          `Көрінетін жазуы «${result.visible_label || "(Мәтінсіз)"}» болатын сілтеме нақты «${result.registrable_domain || result.hostname}» доменіне апарады.`
        )
      );
      card.appendChild(info);
    }

    // Domain summary at top of result
    const domainBox = el("div", "domain-summary-box");

    const hostCell = el("div");
    hostCell.appendChild(el("span", "meta-kv-label", "Хост атауы (Hostname)"));
    hostCell.appendChild(el("span", "meta-kv-value", result.hostname));
    domainBox.appendChild(hostCell);

    const regCell = el("div");
    regCell.appendChild(el("span", "meta-kv-label", "Тіркелетін домен"));
    regCell.appendChild(
      el(
        "span",
        "meta-kv-value",
        result.registrable_domain
          ? result.registrable_domain
          : result.is_ip_address
          ? "Қолжетімсіз (IP-мекенжай)"
          : "Қолжетімсіз"
      )
    );
    domainBox.appendChild(regCell);

    if (result.source_kind === "html" && result.visible_label) {
      const visCell = el("div");
      visCell.appendChild(el("span", "meta-kv-label", "Хатта көрінетін мәтін"));
      visCell.appendChild(el("span", "meta-kv-value", result.visible_label));
      domainBox.appendChild(visCell);
    }

    card.appendChild(domainBox);

    // Non-clickable URL display
    card.appendChild(el("span", "meta-kv-label", "Тексерілген сілтеме (басылмайтын мәтін):"));
    card.appendChild(el("code", "url-raw-text", result.normalized_url || result.submitted_url));

    // Feature contributions (actual model weights * standardized values)
    card.appendChild(createContributionsList(result.explanations, "url"));

    // Advice + explicit low-risk disclaimer
    const disclaimer = el("div", "disclaimer-box");
    disclaimer.appendChild(el("strong", "", "Ескерту: "));
    disclaimer.appendChild(document.createTextNode(result.advice_kk));
    if (safeLevel !== "low" && result.low_risk_disclaimer_kk) {
      // Advice already tailored for high/suspicious
    }
    card.appendChild(disclaimer);

    if (opts.scanId) {
      card.appendChild(
        createInlineFeedbackBar(
          opts.scanId,
          "url",
          result.registrable_domain || result.hostname
        )
      );
    }

    return card;
  }

  function formatDateTimeKk(isoString) {
    if (!isoString) return "—";
    try {
      const d = new Date(isoString);
      return d.toLocaleString("kk-KZ", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_e) {
      return isoString;
    }
  }

  window.SiltemeUI = {
    el,
    clearNode,
    createRiskBadge,
    createContributionsList,
    createInlineFeedbackBar,
    renderURLResultCard,
    formatDateTimeKk,
  };
})();
