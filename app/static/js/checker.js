/**
 * Interactive logic for URL, Email (.eml + paste), and client-side multi-QR code checkers.
 *
 * SECURITY & PRIVACY:
 * - QR decoding runs 100% locally in the browser using bundled zxing-wasm.
 * - Original QR images NEVER leave the user's device.
 * - Only distinct, validated HTTP/HTTPS URLs are sent to POST /api/check/qr.
 * - Non-web QR payloads are displayed as inert text and never executed.
 */
(function () {
  "use strict";

  const UI = window.SiltemeUI;

  // =========================================================================
  // Tab Navigation
  // =========================================================================
  const tabButtons = document.querySelectorAll(".tab-btn");
  const tabPanels = document.querySelectorAll(".tab-panel");

  function activateTab(tabName) {
    tabButtons.forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    tabPanels.forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
  }

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  });

  function showBox(box, text) {
    box.textContent = text;
    box.classList.remove("hidden");
  }

  function hideBox(box) {
    box.textContent = "";
    box.classList.add("hidden");
  }

  // =========================================================================
  // 1. URL CHECKER
  // =========================================================================
  const urlForm = document.getElementById("url-check-form");
  const urlInput = document.getElementById("url-input");
  const urlSubmitBtn = document.getElementById("url-submit-btn");
  const urlError = document.getElementById("url-error");
  const urlResult = document.getElementById("url-result");

  document.querySelectorAll(".demo-url-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      urlInput.value = btn.dataset.url || "";
      urlInput.focus();
    });
  });

  if (urlForm) {
    urlForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      hideBox(urlError);
      UI.clearNode(urlResult);
      urlResult.classList.add("hidden");

      const rawUrl = (urlInput.value || "").trim();
      if (!rawUrl) {
        showBox(urlError, "Тексеру үшін толық HTTP немесе HTTPS сілтемесін енгізіңіз.");
        return;
      }

      urlSubmitBtn.disabled = true;
      urlSubmitBtn.textContent = "Талдануда...";
      try {
        const res = await fetch("/api/check/url", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: rawUrl }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "Сілтемені тексеру кезінде қате орын алды.");
        }

        const card = UI.renderURLResultCard(data.result, { scanId: data.scan_id });
        urlResult.appendChild(card);
        urlResult.classList.remove("hidden");
      } catch (err) {
        showBox(urlError, err.message);
      } finally {
        urlSubmitBtn.disabled = false;
        urlSubmitBtn.textContent = "Тексеру";
      }
    });
  }

  // =========================================================================
  // 2. EMAIL CHECKER (Paste + .eml upload + Demo buttons)
  // =========================================================================
  const emailModeBtns = document.querySelectorAll(".btn-submode");
  const emailPasteForm = document.getElementById("email-paste-form");
  const emailUploadForm = document.getElementById("email-upload-form");
  const emailError = document.getElementById("email-error");
  const emailResult = document.getElementById("email-result");

  const emailSubjectInput = document.getElementById("email-subject");
  const emailFromInput = document.getElementById("email-from");
  const emailReplyToInput = document.getElementById("email-reply-to");
  const emailBodyInput = document.getElementById("email-body");
  const emailPasteSubmitBtn = document.getElementById("email-paste-submit-btn");
  const emailClearBtn = document.getElementById("email-clear-btn");
  const fillDemoEmailBtn = document.getElementById("fill-demo-email-btn");

  const emlDropzone = document.getElementById("eml-dropzone");
  const emlFileInput = document.getElementById("eml-file-input");
  const emlBrowseBtn = document.getElementById("eml-browse-btn");
  const emlSelectedName = document.getElementById("eml-selected-name");
  const emailUploadSubmitBtn = document.getElementById("email-upload-submit-btn");

  function setEmailMode(mode) {
    emailModeBtns.forEach((b) => b.classList.toggle("active", b.dataset.emailMode === mode));
    emailPasteForm.classList.toggle("hidden", mode !== "paste");
    emailUploadForm.classList.toggle("hidden", mode !== "upload");
    hideBox(emailError);
  }

  emailModeBtns.forEach((b) => {
    b.addEventListener("click", () => setEmailMode(b.dataset.emailMode));
  });

  if (fillDemoEmailBtn) {
    fillDemoEmailBtn.addEventListener("click", async () => {
      setEmailMode("paste");
      hideBox(emailError);
      try {
        const res = await fetch("/api/demo/email-paste");
        const demo = await res.json();
        emailSubjectInput.value = demo.subject || "";
        emailFromInput.value = demo.from_header || "";
        emailReplyToInput.value = demo.reply_to_header || "";
        emailBodyInput.value = demo.body || "";
      } catch (_err) {
        showBox(emailError, "Демо хатты жүктеу мүмкін болмады.");
      }
    });
  }

  if (emailClearBtn) {
    emailClearBtn.addEventListener("click", () => {
      emailSubjectInput.value = "";
      emailFromInput.value = "";
      emailReplyToInput.value = "";
      emailBodyInput.value = "";
      hideBox(emailError);
      UI.clearNode(emailResult);
      emailResult.classList.add("hidden");
    });
  }

  function renderEmailAnalysisResult(data) {
    UI.clearNode(emailResult);

    // ---- A. Separate Email Text Assessment Card ----
    const ea = data.email_assessment;
    const safeLevel =
      ea.risk_level === "high" || ea.risk_level === "suspicious" ? ea.risk_level : "low";

    const emailHeading = UI.el("div", "section-heading-row");
    emailHeading.appendChild(UI.el("h3", "", "1. Электрондық хат мәтінін бағалау (TF-IDF + Логистикалық регрессия)"));
    emailResult.appendChild(emailHeading);

    const emailCard = UI.el("article", `result-card risk-${safeLevel}`);
    const topRow = UI.el("div", "result-top-row");
    const leftGroup = UI.el("div", "contrib-main");
    leftGroup.appendChild(UI.createRiskBadge(safeLevel, ea.risk_label_kk, false));
    leftGroup.appendChild(UI.el("span", "score-pill", `Хат мәтінінің қауіп ықтималдығы: ${ea.risk_percent}%`));
    if (ea.is_demo_data) {
      leftGroup.appendChild(UI.el("span", "demo-data-pill", "Демонстрациялық деректер"));
    }
    topRow.appendChild(leftGroup);
    emailCard.appendChild(topRow);

    // Header signals (From vs Reply-To)
    const hs = data.header_signals || {};
    if (hs.reply_to_mismatch && hs.reply_to_warning_kk) {
      const warn = UI.el("div", "signal-banner mismatch");
      warn.appendChild(UI.el("strong", "", "Жіберуші және жауап домендерінің айырмашылығы: "));
      warn.appendChild(document.createTextNode(hs.reply_to_warning_kk));
      emailCard.appendChild(warn);
    }

    if (data.subject_preview || hs.from_address || hs.reply_to_address) {
      const metaBox = UI.el("div", "domain-summary-box");
      if (data.subject_preview) {
        const c = UI.el("div");
        c.appendChild(UI.el("span", "meta-kv-label", "Тақырыбы"));
        c.appendChild(UI.el("span", "meta-kv-value", data.subject_preview));
        metaBox.appendChild(c);
      }
      if (hs.from_address) {
        const c = UI.el("div");
        c.appendChild(UI.el("span", "meta-kv-label", "From мекенжайы"));
        c.appendChild(UI.el("span", "meta-kv-value", `${hs.from_address} (${hs.from_registrable_domain || hs.from_domain})`));
        metaBox.appendChild(c);
      }
      if (hs.reply_to_address) {
        const c = UI.el("div");
        c.appendChild(UI.el("span", "meta-kv-label", "Reply-To мекенжайы"));
        c.appendChild(UI.el("span", "meta-kv-value", `${hs.reply_to_address} (${hs.reply_to_registrable_domain || hs.reply_to_domain})`));
        metaBox.appendChild(c);
      }
      emailCard.appendChild(metaBox);
    }

    if (Array.isArray(data.attachment_names) && data.attachment_names.length > 0) {
      const attBox = UI.el("div", "alert alert-info");
      attBox.textContent = `Тіркемелер табылды (ашылған жоқ, тек атауы көрсетілді): ${data.attachment_names.join(", ")}`;
      emailCard.appendChild(attBox);
    }

    emailCard.appendChild(UI.createContributionsList(ea.explanations, "email"));

    const advice = UI.el("div", "disclaimer-box");
    advice.appendChild(UI.el("strong", "", "Ескерту: "));
    advice.appendChild(document.createTextNode(ea.advice_kk));
    emailCard.appendChild(advice);

    emailCard.appendChild(
      UI.createInlineFeedbackBar(data.scan_id, "email", hs.from_registrable_domain || null)
    );
    emailResult.appendChild(emailCard);

    // ---- B. Separate Link Assessments Section ----
    const ls = data.link_summary || {};
    const linksHeading = UI.el("div", "section-heading-row");
    linksHeading.appendChild(
      UI.el("h3", "", `2. Хаттағы сілтемелерді бөлек бағалау (${ls.link_count || 0} бірегей сілтеме)`)
    );
    if (ls.highest_link_risk_level) {
      const topWrap = UI.el("div", "contrib-main");
      topWrap.appendChild(UI.el("span", "demo-label", "Ең жоғарғы сілтеме қаупі:"));
      topWrap.appendChild(UI.createRiskBadge(ls.highest_link_risk_level, ls.highest_link_risk_label_kk, true));
      linksHeading.appendChild(topWrap);
    }
    emailResult.appendChild(linksHeading);

    const links = Array.isArray(data.links) ? data.links : [];
    if (links.length === 0) {
      const noLinkCard = UI.el("div", "alert alert-info");
      noLinkCard.textContent =
        "Бұл хатта жарамды HTTP немесе HTTPS веб-сілтемелері табылмады. Хат мәтіні жоғарыда бөлек бағаланды.";
      emailResult.appendChild(noLinkCard);
    } else {
      links.forEach((linkItem, idx) => {
        const card = UI.renderURLResultCard(linkItem, {
          scanId: data.scan_id,
          indexLabel: `Сілтеме #${idx + 1}`,
        });
        emailResult.appendChild(card);
      });
    }

    emailResult.classList.remove("hidden");
  }

  if (emailPasteForm) {
    emailPasteForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      hideBox(emailError);
      UI.clearNode(emailResult);
      emailResult.classList.add("hidden");

      const subject = (emailSubjectInput.value || "").trim();
      const body = (emailBodyInput.value || "").trim();
      if (!subject && !body) {
        showBox(emailError, "Талдау үшін хаттың тақырыбын немесе мәтінін енгізіңіз.");
        return;
      }

      emailPasteSubmitBtn.disabled = true;
      emailPasteSubmitBtn.textContent = "Талдануда...";
      try {
        const res = await fetch("/api/check/email/paste", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            subject,
            body,
            from_header: (emailFromInput.value || "").trim(),
            reply_to_header: (emailReplyToInput.value || "").trim(),
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "Хатты тексеру кезінде қате орын алды.");
        }
        renderEmailAnalysisResult(data);
      } catch (err) {
        showBox(emailError, err.message);
      } finally {
        emailPasteSubmitBtn.disabled = false;
        emailPasteSubmitBtn.textContent = "Хатты тексеру";
      }
    });
  }

  // .eml upload dropzone handling
  function updateSelectedEml(file) {
    if (!file) {
      emlSelectedName.classList.add("hidden");
      emlSelectedName.textContent = "";
      return;
    }
    emlSelectedName.textContent = `Таңдалған файл: ${file.name} (${Math.max(1, Math.round(file.size / 1024))} КБ)`;
    emlSelectedName.classList.remove("hidden");
  }

  if (emlBrowseBtn && emlFileInput) {
    emlBrowseBtn.addEventListener("click", () => emlFileInput.click());
    emlFileInput.addEventListener("change", () => updateSelectedEml(emlFileInput.files[0]));
  }

  if (emlDropzone && emlFileInput) {
    emlDropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      emlDropzone.classList.add("drag-over");
    });
    emlDropzone.addEventListener("dragleave", () => emlDropzone.classList.remove("drag-over"));
    emlDropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      emlDropzone.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        emlFileInput.files = e.dataTransfer.files;
        updateSelectedEml(e.dataTransfer.files[0]);
      }
    });
  }

  if (emailUploadForm) {
    emailUploadForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      hideBox(emailError);
      UI.clearNode(emailResult);
      emailResult.classList.add("hidden");

      const file = emlFileInput.files && emlFileInput.files[0];
      if (!file) {
        showBox(emailError, "Талдау үшін алдымен .eml файлын таңдаңыз.");
        return;
      }
      if (!file.name.toLowerCase().endsWith(".eml")) {
        showBox(emailError, "Тек .eml пішіміндегі электрондық пошта файлдарына қолдау көрсетіледі.");
        return;
      }

      const fd = new FormData();
      fd.append("file", file);

      emailUploadSubmitBtn.disabled = true;
      emailUploadSubmitBtn.textContent = "Файл талдануда...";
      try {
        const res = await fetch("/api/check/email/upload", {
          method: "POST",
          body: fd,
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || ".eml файлын талдау кезінде қате орын алды.");
        }
        renderEmailAnalysisResult(data);
      } catch (err) {
        showBox(emailError, err.message);
      } finally {
        emailUploadSubmitBtn.disabled = false;
        emailUploadSubmitBtn.textContent = "Файлды талдау";
      }
    });
  }

  // =========================================================================
  // 3. QR CODE CHECKER (100% client-side multi-QR decoding with zxing-wasm)
  // =========================================================================
  const qrDropzone = document.getElementById("qr-dropzone");
  const qrFileInput = document.getElementById("qr-file-input");
  const qrBrowseBtn = document.getElementById("qr-browse-btn");
  const qrSelectedName = document.getElementById("qr-selected-name");
  const qrStatus = document.getElementById("qr-status");
  const qrError = document.getElementById("qr-error");
  const qrResult = document.getElementById("qr-result");

  let zxingConfigured = false;
  function ensureZXingConfigured() {
    if (zxingConfigured) return;
    if (!window.ZXingWASM) {
      throw new Error("QR-код оқу кітапханасы жүктелмеді. Бетті жаңартып қайта көріңіз.");
    }
    window.ZXingWASM.prepareZXingModule({
      overrides: {
        locateFile: (path) => {
          if (path.endsWith(".wasm")) {
            return "/static/vendor/zxing-wasm/zxing_reader.wasm";
          }
          return `/static/vendor/zxing-wasm/${path}`;
        },
      },
    });
    zxingConfigured = true;
  }

  function isSupportedImageFile(file) {
    const allowedMime = new Set(["image/png", "image/jpeg"]);
    const name = (file.name || "").toLowerCase();
    const hasExt = name.endsWith(".png") || name.endsWith(".jpg") || name.endsWith(".jpeg");
    if (file.type) {
      return allowedMime.has(file.type.toLowerCase());
    }
    return hasExt;
  }

  function loadImageToCanvasImageData(file) {
    return new Promise((resolve, reject) => {
      const objectUrl = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        try {
          const maxDim = 2200;
          let w = img.naturalWidth || img.width;
          let h = img.naturalHeight || img.height;
          if (!w || !h) {
            URL.revokeObjectURL(objectUrl);
            reject(new Error("Сурет өлшемдері жарамсыз."));
            return;
          }
          if (w > maxDim || h > maxDim) {
            const scale = Math.min(maxDim / w, maxDim / h);
            w = Math.max(1, Math.round(w * scale));
            h = Math.max(1, Math.round(h * scale));
          }
          const canvas = document.createElement("canvas");
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext("2d", { willReadFrequently: true });
          ctx.fillStyle = "#ffffff";
          ctx.fillRect(0, 0, w, h);
          ctx.drawImage(img, 0, 0, w, h);
          const imageData = ctx.getImageData(0, 0, w, h);
          URL.revokeObjectURL(objectUrl);
          resolve(imageData);
        } catch (err) {
          URL.revokeObjectURL(objectUrl);
          reject(err);
        }
      };
      img.onerror = () => {
        URL.revokeObjectURL(objectUrl);
        reject(
          new Error(
            "Суретті оқу мүмкін болмады. Файл бүлінген немесе жарамсыз PNG/JPEG суреті болуы мүмкін."
          )
        );
      };
      img.src = objectUrl;
    });
  }

  function classifyDecodedQRPayload(rawText) {
    const text = String(rawText || "").trim();
    if (!text) {
      return { kind: "non_web", typeLabelKk: "Бос QR мазмұны", text: "" };
    }

    // Strict check for complete http:// or https:// web destinations
    if (/^https?:\/\//i.test(text) && !/\s/.test(text)) {
      try {
        const parsed = new URL(text);
        if ((parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.hostname) {
          // Require either dot in hostname or valid IPv6 bracket
          if (parsed.hostname.includes(".") || parsed.hostname.startsWith("[")) {
            return { kind: "web", url: text };
          }
        }
      } catch (_e) {
        // Fall through to non-web/malformed classification
      }
    }

    const upper = text.toUpperCase();
    let typeLabel = "Қарапайым мәтін (веб-сілтеме емес — орындалмады)";
    if (upper.startsWith("WIFI:")) {
      typeLabel = "Wi-Fi желісінің баптауы (веб-сілтеме емес — орындалмады)";
    } else if (upper.startsWith("MAILTO:")) {
      typeLabel = "Электрондық пошта мекенжайы (веб-сілтеме емес — орындалмады)";
    } else if (upper.startsWith("TEL:")) {
      typeLabel = "Телефон нөмірі (веб-сілтеме емес — орындалмады)";
    } else if (upper.startsWith("BEGIN:VCARD")) {
      typeLabel = "Байланыс картасы vCard (веб-сілтеме емес — орындалмады)";
    } else if (upper.startsWith("SMSTO:") || upper.startsWith("SMS:")) {
      typeLabel = "SMS пәрмені (веб-сілтеме емес — орындалмады)";
    } else if (/^[a-z][a-z0-9+.-]*:/i.test(text)) {
      typeLabel = "Қолдау көрсетілмейтін хаттама (веб-сілтеме емес — орындалмады)";
    }

    return { kind: "non_web", typeLabelKk: typeLabel, text };
  }

  async function handleQRFile(file) {
    hideBox(qrError);
    hideBox(qrStatus);
    UI.clearNode(qrResult);
    qrResult.classList.add("hidden");

    if (!file) return;

    qrSelectedName.textContent = `Таңдалған сурет: ${file.name} (тек осы браузерде өңделеді)`;
    qrSelectedName.classList.remove("hidden");

    if (!isSupportedImageFile(file)) {
      showBox(
        qrError,
        "Қолдау көрсетілмейтін файл пішімі. Тек PNG немесе JPEG (.png, .jpg, .jpeg) суреттері қабылданады."
      );
      return;
    }

    showBox(qrStatus, "Сурет браузерде оқылып, QR-кодтар декодталуда...");

    try {
      ensureZXingConfigured();
      const imageData = await loadImageToCanvasImageData(file);

      const decodedSymbols = await window.ZXingWASM.readBarcodesFromImageData(imageData, {
        formats: ["QRCode"],
        tryHarder: true,
        tryRotate: true,
        tryInvert: true,
        maxNumberOfSymbols: 25,
      });

      hideBox(qrStatus);

      if (!Array.isArray(decodedSymbols) || decodedSymbols.length === 0) {
        showBox(
          qrError,
          "Бұл суреттен QR-код табылмады. Суреттің анық әрі толық көрінуін тексеріп, қайта көріңіз."
        );
        return;
      }

      const distinctWebUrls = [];
      const seenWeb = new Set();
      const nonWebPayloads = [];
      const seenNonWeb = new Set();

      decodedSymbols.forEach((sym) => {
        const classified = classifyDecodedQRPayload(sym.text || "");
        if (classified.kind === "web") {
          if (!seenWeb.has(classified.url)) {
            seenWeb.add(classified.url);
            distinctWebUrls.push(classified.url);
          }
        } else {
          const key = `${classified.typeLabelKk}::${classified.text}`;
          if (!seenNonWeb.has(key)) {
            seenNonWeb.add(key);
            nonWebPayloads.push(classified);
          }
        }
      });

      // Summary banner
      const summaryBanner = UI.el("div", "alert alert-info");
      summaryBanner.textContent =
        `Браузерде ${decodedSymbols.length} QR-код оқылды ` +
        `(бірегей веб-сілтемелер: ${distinctWebUrls.length}, веб емес деректер: ${nonWebPayloads.length}). ` +
        `Бастапқы сурет құрылғыңызда қалды.`;
      qrResult.appendChild(summaryBanner);

      // Render non-web payloads locally (NEVER executed, NEVER sent to server)
      if (nonWebPayloads.length > 0) {
        const nwHeading = UI.el("div", "section-heading-row");
        nwHeading.appendChild(
          UI.el("h3", "", "Веб-сілтеме емес QR мазмұндары (серверге жіберілмеді және орындалмады)")
        );
        qrResult.appendChild(nwHeading);

        nonWebPayloads.forEach((item) => {
          const card = UI.el("article", "result-card");
          card.appendChild(UI.el("span", "meta-tag meta-tag-warn", item.typeLabelKk));
          const code = UI.el("code", "url-raw-text", item.text || "(Бос)");
          code.style.marginTop = "10px";
          card.appendChild(code);
          qrResult.appendChild(card);
        });
      }

      // Send ONLY distinct validated HTTP/HTTPS URLs to shared server URL analyzer
      if (distinctWebUrls.length > 0) {
        showBox(qrStatus, "Декодталған веб-сілтемелер ортақ URL моделі арқылы бағалануда...");
        const res = await fetch("/api/check/qr", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ urls: distinctWebUrls }),
        });
        hideBox(qrStatus);
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "QR сілтемелерін бағалау кезінде қате орын алды.");
        }

        const webHeading = UI.el("div", "section-heading-row");
        webHeading.appendChild(
          UI.el("h3", "", `Декодталған веб-сілтемелерді бағалау (${data.link_count})`)
        );
        if (data.highest_link_risk_level) {
          const topWrap = UI.el("div", "contrib-main");
          topWrap.appendChild(UI.el("span", "demo-label", "Ең жоғарғы қауіп:"));
          topWrap.appendChild(
            UI.createRiskBadge(data.highest_link_risk_level, data.highest_link_risk_label_kk, true)
          );
          webHeading.appendChild(topWrap);
        }
        qrResult.appendChild(webHeading);

        data.results.forEach((item, idx) => {
          const card = UI.renderURLResultCard(item, {
            scanId: data.scan_id,
            indexLabel: `QR сілтеме #${idx + 1}`,
          });
          qrResult.appendChild(card);
        });
      }

      qrResult.classList.remove("hidden");
    } catch (err) {
      hideBox(qrStatus);
      showBox(
        qrError,
        err && err.message
          ? err.message
          : "Суретті өңдеу немесе QR-кодты оқу кезінде қате орын алды."
      );
    }
  }

  if (qrBrowseBtn && qrFileInput) {
    qrBrowseBtn.addEventListener("click", () => qrFileInput.click());
    qrFileInput.addEventListener("change", () => {
      if (qrFileInput.files && qrFileInput.files[0]) {
        handleQRFile(qrFileInput.files[0]);
      }
    });
  }

  if (qrDropzone) {
    qrDropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      qrDropzone.classList.add("drag-over");
    });
    qrDropzone.addEventListener("dragleave", () => qrDropzone.classList.remove("drag-over"));
    qrDropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      qrDropzone.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        handleQRFile(e.dataTransfer.files[0]);
      }
    });
  }
})();
