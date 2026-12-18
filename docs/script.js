// Wasla website — English / Arabic toggle, copy button, reveal animation
const ar = {
  nav_how: "إزاي بتشتغل",
  nav_safety: "الأمان",
  nav_setup: "التثبيت",
  nav_faq: "أسئلة",
  nav_download: "حمّل",
  hero_title: "استخدم أي مساعد AI كـcoding agent.",
  hero_sub: "وصلة بتوصل مساعد الـAI بتاعك — Muse وCursor وWindsurf وغيرهم من أدوات MCP — بفولدرات مشروعك. بيعدّل ملفات حقيقية، وبيشغّل اختباراتك، وبيسألك قبل أي حاجة مهمة.",
  hero_download: "⬇ حمّل لويندوز",
  hero_note: "مجاني · مفتوح المصدر · إصدار 1.0.0",
  app_connected: "متصل",
  app_files: "الملفات",
  app_changes: "التغييرات",
  app_approvals: "الموافقات",
  app_activity: "النشاط",
  app_why: "المساعد مستني موافقتك.",
  app_approve: "وافق",
  app_deny: "ارفض",
  app_locked: "مقفول",
  how_title: "إزاي بتشتغل",
  how_1t: "ضيف مشروعك",
  how_1: "اختار فولدر في وصلة. هو بس اللي بيبقى متاح.",
  how_2t: "وصّل المساعد",
  how_2: "أمر Tailscale واحد + التوكن، من إعداد المساعد الآمن.",
  how_3t: "اطلب وبس",
  how_3: "المساعد بيبرمج في مشروعك، وانت بتوافق على المهم.",
  feat_1t: "فولدراتك بس",
  feat_1: "ولا حاجة تانية على جهازك.",
  feat_2t: "موافقات",
  feat_2: "الحذف والتثبيت والcommit بيستنوك.",
  feat_3t: "الأسرار مقفولة",
  feat_3: ".env والمفاتيح عمرها ما بتتفتح.",
  feat_4t: "التراجع مدمج",
  feat_4: "نسخ احتياطية للكتابة، وسلة للحذف.",
  safe_title: "انت اللي متحكم",
  safe_free_t: "حر",
  safe_free: "قراءة وتعديل وبحث وتشغيل أوامر تطوير.",
  safe_ask_t: "اسأل الأول",
  safe_ask: "حذف، تثبيت، git commit/push، إعدادات حساسة.",
  safe_no_t: "ممنوع",
  safe_no: "الأسرار، وأي حاجة بره مشاريعك.",
  safe_note: "شبكة Tailscale خاصة بس. عمرها ما بتطلع للإنترنت.",
  setup_title: "التثبيت في ٥ دقايق",
  setup_1: "ثبّت وصلة من تحت. لو SmartScreen حذّرك، اختار «More info ← Run anyway».",
  setup_2: "ثبّت Tailscale وسجّل دخولك.",
  setup_2link: "حمّله ↗",
  setup_3: "افتح وصلة ← Add project ← اختار فولدرك.",
  setup_4: "شغّل في PowerShell:",
  copy: "انسخ",
  setup_5: "إعدادات وصلة ← Copy MCP token ← ادّيه للمساعد في إعداده الآمن. أوعى تلصقه في الشات.",
  connect_title: "وصّل مساعد الـAI بتاعك",
  connect_sub: "ابعت البرومبت ده لأي مساعد بيدعم MCP. بدّل &lt;WASLA_URL&gt; بـ http://127.0.0.1:8765/mcp لو المساعد على نفس الجهاز، أو لينك Tailscale بتاعك https://&lt;device&gt;.&lt;tailnet&gt;.ts.net/mcp، و&lt;MCP_TOKEN&gt; بالتوكن من إعدادات وصلة ← Copy MCP token.",
  dl_title: "التحميل",
  dl_btn: "حمّل المثبّت",
  dl_releases_t: "الإصدارات",
  dl_releases: "كل النسخ وملاحظاتها.",
  dl_source_t: "الكود المصدري",
  dl_source: "Rust + Tauri 2. ابنيه بنفسك.",
  dl_tailscale: "مطلوب للاتصال الخاص.",
  dl_tailscale_btn: "حمّل Tailscale",
  faq_title: "أسئلة شائعة",
  faq_1q: "جهازي مكشوف للإنترنت؟",
  faq_1a: "لأ. وصلة متاحة بس جوه شبكة Tailscale الخاصة بيك، وبالتوكن السري بتاعك.",
  faq_2q: "المساعد يقدر يقرأ .env بتاعي؟",
  faq_2a: "أبدًا. الأسرار محظورة في وصلة نفسها.",
  faq_3q: "لازم جهازي يفضل شغال؟",
  faq_3a: "أيوه. اقفل وصلة من جنب الساعة والاتصال بيتقطع.",
  faq_4q: "ليه تحذير ويندوز؟",
  faq_4a: "المثبّت لسه مش موقّع بشهادة. الكود متاح على GitHub.",
  footer_releases: "الإصدارات"
};

const english = {};
document.querySelectorAll("[data-i18n]").forEach((el) => {
  english[el.dataset.i18n] = el.innerHTML;
});

const langBtn = document.getElementById("langBtn");

function setLanguage(lang) {
  const isAr = lang === "ar";
  document.documentElement.lang = isAr ? "ar" : "en";
  document.documentElement.dir = isAr ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n;
    el.innerHTML = isAr && ar[key] ? ar[key] : english[key];
  });
  langBtn.textContent = isAr ? "English" : "العربية";
  try { localStorage.setItem("wasla-lang", lang); } catch (e) { /* private mode */ }
}

langBtn.addEventListener("click", () => {
  setLanguage(document.documentElement.lang === "ar" ? "en" : "ar");
});

let saved = null;
try { saved = localStorage.getItem("wasla-lang"); } catch (e) { /* ignore */ }
if (saved === "ar" || (!saved && navigator.language && navigator.language.startsWith("ar"))) {
  setLanguage("ar");
}

// Mobile menu
const burger = document.getElementById("burger");
const navLinks = document.getElementById("navLinks");
burger.addEventListener("click", () => {
  const open = navLinks.classList.toggle("open");
  burger.setAttribute("aria-expanded", open);
});
navLinks.querySelectorAll("a").forEach((a) => a.addEventListener("click", () => {
  navLinks.classList.remove("open");
  burger.setAttribute("aria-expanded", "false");
}));

// Copy button
document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const text = document.getElementById(btn.dataset.copy).textContent.trim();
    try {
      await navigator.clipboard.writeText(text);
      const old = btn.textContent;
      btn.textContent = document.documentElement.lang === "ar" ? "اتنسخ ✓" : "Copied ✓";
      setTimeout(() => { btn.textContent = old; }, 1600);
    } catch (e) { /* clipboard unavailable */ }
  });
});

// Reveal on scroll
const observer = new IntersectionObserver((entries) => {
  entries.forEach((entry) => {
    if (entry.isIntersecting) {
      entry.target.classList.add("visible");
      observer.unobserve(entry.target);
    }
  });
}, { threshold: 0.12 });
document.querySelectorAll(".reveal").forEach((el) => observer.observe(el));

document.getElementById("year").textContent = new Date().getFullYear();
