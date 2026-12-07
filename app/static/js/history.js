/**
 * Private session scan history page: filtering, clear-history confirmation modal, and feedback modal.
 */
(function () {
  "use strict";

  const UI = window.SiltemeUI;

  const filterSource = document.getElementById("filter-source");
  const filterRisk = document.getElementById("filter-risk");
  const historyCount = document.getElementById("history-count");
  const historyLoading = document.getElementById("history-loading");
  const historyEmpty = document.getElementById("history-empty");
  const historyTableWrap = document.getElementById("history-table-wrap");
  const historyTbody = document.getElementById("history-tbody");
  const historyMessage = document.getElementById("history-message");
  const historyError = document.getElementById("history-error");

  // Clear history modal
  const openClearBtn = document.getElementById("open-clear-modal-btn");
  const clearModal = document.getElementById("clear-modal");
  const cancelClearBtn = document.getElementById("cancel-clear-btn");
  const confirmClearBtn = document.getElementById("confirm-clear-btn");

  // Feedback modal
  const feedbackModal = document.getElementById("feedback-modal");
  const feedbackForm = document.getElementById("feedback-form");
  const cancelFeedbackBtn = document.getElementById("cancel-feedback-btn");
  const fbScanId = document.getElementById("fb-scan-id");
  const fbDomainHint = document.getElementById("fb-domain-hint");
  const fbComponent = document.getElementById("fb-component");
  const fbReportType = document.getElementById("fb-report-type");

  function showNotice(box, text) {
    box.textContent = text;
    box.classList.remove("hidden");
  }

  function hideNotice(box) {
    box.textContent = "";
    box.classList.add("hidden");
  }

  async function loadHistory() {
    hideNotice(historyError);
    historyLoading.classList.remove("hidden");
    historyEmpty.classList.add("hidden");
    historyTableWrap.classList.add("hidden");

    const params = new URLSearchParams({
      source_type: filterSource.value || "all",
      risk_level: filterRisk.value || "all",
    });

    try {
      const res = await fetch(`/api/history?${params.toString()}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Тарихты жүктеу сәтсіз аяқталды.");
      }

      const items = Array.isArray(data.items) ? data.items : [];
      historyCount.textContent = String(items.length);
      historyLoading.classList.add("hidden");

      if (items.length === 0) {
        historyEmpty.classList.remove("hidden");
        return;
      }

      UI.clearNode(historyTbody);
      items.forEach((item) => {
        const tr = UI.el("tr");

        // 1. Time
        tr.appendChild(UI.el("td", "", UI.formatDateTimeKk(item.created_at)));

        // 2. Source type
        const srcTd = UI.el("td");
        srcTd.appendChild(UI.el("span", "meta-tag", item.source_label_kk));
        if (item.is_demo_model) {
          srcTd.appendChild(UI.el("span", "meta-tag meta-tag-warn", "Демо модель"));
        }
        tr.appendChild(srcTd);

        // 3. Domain summary & link count (metadata only, no raw URL/email)
        const domTd = UI.el("td");
        domTd.appendChild(UI.el("strong", "", item.domain_summary || "—"));
        const subMeta = UI.el("div");
        if (item.link_count > 0) {
          subMeta.appendChild(UI.el("span", "meta-tag", `Сілтеме: ${item.link_count}`));
        } else if (item.source_type === "email") {
          subMeta.appendChild(UI.el("span", "meta-tag", "Сілтемесіз хат"));
        }
        if (item.has_domain_mismatch) {
          subMeta.appendChild(UI.el("span", "meta-tag meta-tag-warn", "Домен сәйкессіздігі"));
        }
        if (item.has_reply_to_mismatch) {
          subMeta.appendChild(UI.el("span", "meta-tag meta-tag-warn", "Reply-To айырмашылығы"));
        }
        domTd.appendChild(subMeta);
        tr.appendChild(domTd);

        // 4. Highest link risk
        const linkRiskTd = UI.el("td");
        if (item.link_risk_level) {
          linkRiskTd.appendChild(
            UI.createRiskBadge(item.link_risk_level, item.link_risk_label_kk, true)
          );
          if (item.link_risk_percent !== null && item.link_risk_percent !== undefined) {
            linkRiskTd.appendChild(UI.el("div", "stat-sub", `${item.link_risk_percent}%`));
          }
        } else {
          linkRiskTd.textContent = "—";
        }
        tr.appendChild(linkRiskTd);

        // 5. Separate email-text risk
        const emailRiskTd = UI.el("td");
        if (item.email_risk_level) {
          emailRiskTd.appendChild(
            UI.createRiskBadge(item.email_risk_level, item.email_risk_label_kk, true)
          );
          if (item.email_risk_percent !== null && item.email_risk_percent !== undefined) {
            emailRiskTd.appendChild(UI.el("div", "stat-sub", `${item.email_risk_percent}%`));
          }
        } else {
          emailRiskTd.textContent = "—";
        }
        tr.appendChild(emailRiskTd);

        // 6. Feedback actions / badges
        const fbTd = UI.el("td");
        if (Array.isArray(item.feedback) && item.feedback.length > 0) {
          item.feedback.forEach((fb) => {
            fbTd.appendChild(
              UI.el(
                "div",
                "meta-tag",
                fb.report_type === "false_positive" ? "Жалған дабыл белгіленді" : "Фишинг белгіленді"
              )
            );
          });
        }
        const reportBtn = UI.el("button", "btn btn-ghost btn-sm", "Қатені хабарлау");
        reportBtn.type = "button";
        reportBtn.addEventListener("click", () => openFeedbackModal(item));
        fbTd.appendChild(reportBtn);
        tr.appendChild(fbTd);

        historyTbody.appendChild(tr);
      });

      historyTableWrap.classList.remove("hidden");
    } catch (err) {
      historyLoading.classList.add("hidden");
      showNotice(historyError, err.message);
    }
  }

  function openFeedbackModal(item) {
    fbScanId.value = String(item.id);
    fbDomainHint.value = item.domain_summary || "";
    // Default component based on source type
    fbComponent.value = item.source_type === "email" && !item.link_risk_level ? "email" : "url";
    feedbackModal.classList.remove("hidden");
  }

  function closeFeedbackModal() {
    feedbackModal.classList.add("hidden");
  }

  filterSource.addEventListener("change", loadHistory);
  filterRisk.addEventListener("change", loadHistory);

  openClearBtn.addEventListener("click", () => clearModal.classList.remove("hidden"));
  cancelClearBtn.addEventListener("click", () => clearModal.classList.add("hidden"));

  confirmClearBtn.addEventListener("click", async () => {
    confirmClearBtn.disabled = true;
    try {
      const res = await fetch("/api/history", { method: "DELETE" });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Тарихты тазарту сәтсіз аяқталды.");
      }
      clearModal.classList.add("hidden");
      showNotice(historyMessage, data.message_kk || "Тарих тазартылды.");
      await loadHistory();
    } catch (err) {
      clearModal.classList.add("hidden");
      showNotice(historyError, err.message);
    } finally {
      confirmClearBtn.disabled = false;
    }
  });

  cancelFeedbackBtn.addEventListener("click", closeFeedbackModal);

  feedbackForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    hideNotice(historyError);
    try {
      const res = await fetch("/api/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scan_id: Number(fbScanId.value),
          target_component: fbComponent.value,
          report_type: fbReportType.value,
          domain_hint: fbDomainHint.value || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Кері байланыс жіберілмеді.");
      }
      closeFeedbackModal();
      showNotice(historyMessage, data.message_kk || "Кері байланыс сақталды.");
      await loadHistory();
    } catch (err) {
      closeFeedbackModal();
      showNotice(historyError, err.message);
    }
  });

  // Close modals when clicking backdrop
  clearModal.addEventListener("click", (e) => {
    if (e.target === clearModal) clearModal.classList.add("hidden");
  });
  feedbackModal.addEventListener("click", (e) => {
    if (e.target === feedbackModal) closeFeedbackModal();
  });

  loadHistory();
})();
