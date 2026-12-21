// authelia-py 학습 가이드 — 사이드바·목차·이전/다음·다이어그램 렌더링
// 각 챕터 HTML은 <body data-chapter="01"> 과 <main> 만 가지면 된다.

const PARTS = [
  { title: "Part I · 기초", chapters: ["01", "02"] },
  { title: "Part II · 인증", chapters: ["03", "04", "05"] },
  { title: "Part III · 인가", chapters: ["06"] },
  { title: "Part IV · OAuth 2.0 / OIDC", chapters: ["07", "08", "09", "10"] },
  { title: "Part V · 운영과 보안", chapters: ["11", "12"] },
];

const CHAPTERS = [
  { id: "01", file: "01-overview.html", title: "SSO와 authelia-py의 큰 그림" },
  { id: "02", file: "02-architecture.html", title: "아키텍처와 인프라 계층" },
  { id: "03", file: "03-first-factor.html", title: "비밀번호·디렉터리·1차 인증과 규제" },
  { id: "04", file: "04-second-factor.html", title: "다중 인증: TOTP · WebAuthn · Duo" },
  { id: "05", file: "05-session-web-security.html", title: "세션·쿠키·웹 보안" },
  { id: "06", file: "06-forward-auth.html", title: "Forward-auth와 접근 제어" },
  { id: "07", file: "07-oauth2-history.html", title: "OAuth의 탄생과 OAuth 2.0" },
  { id: "08", file: "08-oidc-jose.html", title: "OpenID Connect와 JOSE/JWT" },
  { id: "09", file: "09-oidc-authorize.html", title: "OIDC 구현 ①: 인가 엔드포인트" },
  { id: "10", file: "10-oidc-token.html", title: "OIDC 구현 ②: 토큰과 리소스 엔드포인트" },
  { id: "11", file: "11-storage-operations.html", title: "저장소·암호화·운영" },
  { id: "12", file: "12-threat-model.html", title: "위협 모델과 표준 지도" },
];

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else n.setAttribute(k, v);
  }
  for (const c of children) n.append(c);
  return n;
}

function buildSidebar(current) {
  const aside = el("nav", { class: "sidebar", "aria-label": "챕터" });
  aside.append(
    el("div", { class: "brand" }, el("a", { href: "index.html" }, "authelia-py 학습 가이드")),
    el("div", { class: "brand-sub" }, "SSO · OAuth 2.0 · OIDC를 코드로 읽기"),
  );
  for (const part of PARTS) {
    aside.append(el("div", { class: "part" }, part.title));
    const ol = el("ol");
    for (const id of part.chapters) {
      const ch = CHAPTERS.find((c) => c.id === id);
      const a = el("a", { href: ch.file }, el("span", { class: "num" }, ch.id), el("span", {}, ch.title));
      if (ch.id === current) a.classList.add("active");
      ol.append(el("li", {}, a));
    }
    aside.append(ol);
  }
  return aside;
}

function slug(text, used) {
  let s = text.trim().toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-|-$/g, "") || "sec";
  let k = s, i = 2;
  while (used.has(k)) k = `${s}-${i++}`;
  used.add(k);
  return k;
}

function buildToc(main) {
  const heads = main.querySelectorAll("h2, h3");
  if (!heads.length) return null;
  const used = new Set();
  const toc = el("nav", { class: "toc", "aria-label": "이 장의 목차" }, el("div", { class: "toc-title" }, "이 장에서"));
  const links = [];
  for (const h of heads) {
    if (!h.id) h.id = slug(h.textContent, used);
    const a = el("a", { href: `#${h.id}`, class: h.tagName.toLowerCase() }, h.textContent);
    toc.append(a);
    links.push([h, a]);
  }
  const onScroll = () => {
    let cur = links[0];
    for (const pair of links) if (pair[0].getBoundingClientRect().top < 120) cur = pair;
    links.forEach(([, a]) => a.classList.toggle("active", a === cur[1]));
  };
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();
  return toc;
}

function buildChapterNav(current) {
  const i = CHAPTERS.findIndex((c) => c.id === current);
  const nav = el("div", { class: "chapter-nav" });
  const prev = CHAPTERS[i - 1], next = CHAPTERS[i + 1];
  nav.append(prev
    ? el("a", { href: prev.file, class: "prev" }, el("span", { class: "dir" }, "← 이전 장"), `${prev.id}. ${prev.title}`)
    : el("a", { href: "index.html", class: "prev" }, el("span", { class: "dir" }, "← 목차"), "학습 가이드 홈"));
  if (next) nav.append(el("a", { href: next.file, class: "next" }, el("span", { class: "dir" }, "다음 장 →"), `${next.id}. ${next.title}`));
  return nav;
}

// 모든 inline SVG가 공유하는 화살표 마커 (marker-end="url(#arrow)")
function injectMarkers() {
  const colors = { arrow: "var(--ink-mute)", "arrow-accent": "var(--accent)", "arrow-red": "var(--red)", "arrow-green": "var(--green)" };
  const defs = Object.entries(colors).map(([id, c]) =>
    `<marker id="${id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" style="fill:${c}"/></marker>`).join("");
  document.body.insertAdjacentHTML("afterbegin", `<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>${defs}</defs></svg>`);
}

async function renderDiagrams() {
  if (document.querySelector(".mermaid")) {
    try {
      const { default: mermaid } = await import("https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs");
      const dark = matchMedia("(prefers-color-scheme: dark)").matches;
      mermaid.initialize({
        startOnLoad: false,
        theme: dark ? "dark" : "neutral",
        fontFamily: getComputedStyle(document.body).fontFamily,
        sequence: { mirrorActors: false, showSequenceNumbers: true, wrap: true },
        flowchart: { curve: "basis", htmlLabels: true },
      });
      await mermaid.run({ querySelector: ".mermaid" });
    } catch (e) {
      console.warn("mermaid 로드 실패(오프라인?) — 다이어그램 원문을 그대로 표시합니다.", e);
      document.querySelectorAll(".mermaid").forEach((m) => { m.style.whiteSpace = "pre"; m.style.fontFamily = "var(--mono)"; m.style.fontSize = "12px"; });
    }
  }
  if (document.querySelector("pre code")) {
    try {
      const { default: hljs } = await import("https://cdn.jsdelivr.net/npm/@highlightjs/cdn-assets@11/es/highlight.min.js");
      const theme = matchMedia("(prefers-color-scheme: dark)").matches ? "github-dark" : "github";
      document.head.append(el("link", { rel: "stylesheet", href: `https://cdn.jsdelivr.net/npm/@highlightjs/cdn-assets@11/styles/${theme}.min.css` }));
      document.querySelectorAll("pre code").forEach((b) => hljs.highlightElement(b));
    } catch (e) { /* 하이라이트 없이 표시 */ }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const current = document.body.dataset.chapter || "";
  const main = document.querySelector("main");
  injectMarkers();
  const layout = el("div", { class: "layout" });
  main.replaceWith(layout);
  layout.append(buildSidebar(current), main);
  if (current) {
    main.append(buildChapterNav(current));
    const toc = buildToc(main);
    if (toc) layout.append(toc);
  }
  if (location.hash) document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView();
  renderDiagrams();
});
