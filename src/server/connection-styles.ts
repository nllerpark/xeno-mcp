/** Inline styles for server-rendered pages, including pages with scripts disabled by CSP. */
export const XENO_BASE_STYLES = `
:root {
  color-scheme: light dark;
  --page:#f8f7f3; --surface:#fffefb; --ink:#232225; --soft:#59565e; --line:#ddd9d3;
  --field:#807a82; --tint:#efede8; --accent:#59409a; --brand:#29262d; --on-brand:#fffefb;
  --focus:#6644b3; --ok-bg:#e5f2e9; --ok:#245b3d; --caution:#faefd9; --amber:#74460e;
  --danger:#a12740; --danger-bg:#f9eaee;
  --sans:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,monospace;
}
@media (prefers-color-scheme:dark) {
  :root {
    --page:#151418; --surface:#1e1c22; --ink:#f0edf4; --soft:#bdb7c6; --line:#39353f;
    --field:#81788d; --tint:#292531; --accent:#cfbbff; --brand:#d5c4ff; --on-brand:#231933;
    --focus:#c9abff; --ok-bg:#23392d; --ok:#a8e4bf; --caution:#3c2e21; --amber:#ffd699;
    --danger:#ffadc1; --danger-bg:#402732;
  }
}
*,*::before,*::after { box-sizing:border-box }
[hidden] { display:none !important }
html { -webkit-text-size-adjust:100% }
body { margin:0; background:var(--page); color:var(--ink); font:1rem/1.55 var(--sans) }
h1,h2,h3 { line-height:1.2; letter-spacing:-.035em; margin:0; font-weight:650 }
h1 { font-size:clamp(1.8rem,4.2vw,2.65rem); letter-spacing:-.055em }
h2 { font-size:1.25rem }
h3 { font-size:1.06rem }
p,li,dd { overflow-wrap:anywhere }
p { margin:.65rem 0 }
a { color:var(--accent); text-underline-offset:.18em }
a:hover { text-decoration-thickness:2px }
:focus-visible { outline:3px solid var(--focus); outline-offset:3px }
.skip-link { position:fixed; z-index:3; inset:.6rem auto auto .6rem; translate:0 -200%; padding:.65rem 1rem; background:var(--surface); border:1px solid var(--field); border-radius:.5rem }
.skip-link:focus { translate:0 0 }
.brand-bar { background:var(--surface); border-bottom:1px solid var(--line) }
.brand-inner { max-width:1280px; min-height:64px; padding:0 clamp(1rem,4vw,2.5rem); margin:auto; display:flex; align-items:center; gap:.7rem }
.wordmark { display:inline-flex; align-items:center; gap:.65rem; color:var(--ink); font-size:.92rem; font-weight:780; letter-spacing:.15em; text-decoration:none }
.wordmark img { display:block; width:32px; height:32px }
.brand-context { color:var(--soft); border-left:1px solid var(--line); padding-left:.7rem; font-size:.87rem }
.shell { width:min(100%,1280px); margin-inline:auto; padding:0 max(clamp(1rem,4vw,2.5rem),env(safe-area-inset-right)) max(2.5rem,env(safe-area-inset-bottom)) max(clamp(1rem,4vw,2.5rem),env(safe-area-inset-left)) }
.shell--form { max-width:720px; padding-top:clamp(1.4rem,7vw,4.5rem) }
.shell--form h1 { font-size:clamp(1.65rem,5vw,2.2rem); margin-bottom:.85rem }
.shell--form h2 { margin-top:1.15rem }
.card,dialog { background:var(--surface); color:var(--ink); border:1px solid var(--line); border-radius:12px }
.card { padding:clamp(1rem,3vw,1.5rem); min-width:0 }
.card + .card { margin-top:1rem }
hr { border:0; border-top:1px solid var(--line); margin:1.5rem 0 }
form,fieldset,details,summary,article,section,.actions>* { min-width:0; max-width:100%; overflow-wrap:anywhere }
fieldset { border:1px solid var(--line); border-radius:8px; margin:1rem 0; padding:.8rem }
label { display:block; font-weight:620; margin-top:.85rem; font-size:.92rem; color:var(--ink) }
input:not([type=hidden],[type=checkbox],[type=radio],[type=file]),select,textarea {
  display:block; width:100%; min-width:0; max-width:100%; min-height:44px; font:400 1rem/1.4 var(--sans);
  padding:.62rem .75rem; margin-top:.32rem; background:var(--surface); color:var(--ink); border:1px solid var(--field); border-radius:7px
}
input::placeholder,textarea::placeholder { color:var(--soft); opacity:1 }
input[readonly] { background:var(--tint) }
input[type=file] { display:block; width:100%; margin-top:.55rem; min-height:44px }
input[type=file]::file-selector-button { min-height:44px; cursor:pointer; font:inherit; padding:.4rem .65rem; border-radius:7px; margin-right:.5rem; border:1px solid var(--field); background:var(--surface); color:var(--ink) }
input[type=checkbox],input[type=radio] { accent-color:var(--accent); width:1.15rem; height:1.15rem; vertical-align:middle; margin:0 .28rem .12rem 0 }
.actions { display:flex; align-items:center; flex-wrap:wrap; gap:.6rem; margin-top:1rem }
button,.btn,.heading>a {
  display:inline-flex; align-items:center; justify-content:center; gap:.4rem; min-height:44px; padding:.58rem .9rem;
  background:var(--surface); color:var(--ink); border:1px solid var(--field); border-radius:7px;
  font:650 .91rem/1.3 var(--sans); cursor:pointer; text-decoration:none; text-align:center; touch-action:manipulation;
}
button:hover:not(:disabled),.btn:hover,.heading>a:hover { box-shadow:inset 0 0 0 1px currentColor }
.primary,.heading>a { background:var(--brand); border-color:var(--brand); color:var(--on-brand) }
.danger { color:var(--danger); border-color:var(--danger) }
button:disabled { opacity:.67; cursor:default }
.warn,.badge-access,.notice,.err,.note,.ok { border:1px solid currentColor; border-radius:8px; padding:.65rem .9rem; margin:.85rem 0 }
.warn { color:var(--amber); background:var(--caution) }
.badge-access,.ok { color:var(--ok); background:var(--ok-bg) }
.err { color:var(--danger); background:var(--danger-bg) }
.note,.notice { color:var(--ink); background:var(--tint); border-color:var(--line) }
code,kbd { padding:.13rem .32rem; border-radius:4px; background:var(--tint); color:var(--ink); font:.875em/1.5 var(--mono); overflow-wrap:anywhere }
pre { background:var(--tint); padding:.85rem; border-radius:7px; overflow:auto; max-width:100% }
pre code { padding:0; background:none }
summary { min-height:44px; padding:.66rem 0; color:var(--accent); font-weight:620; cursor:pointer }
summary:hover { text-decoration:underline; text-underline-offset:.18em }
.muted,.lc-hint { color:var(--soft); font-size:.9rem }
.lc-hint { font-weight:400; display:block }
.check,.check-row { display:flex; gap:.55rem; align-items:flex-start; min-height:44px; font-weight:500 }
.check input,.check-row input { flex:none; margin-top:.14rem }
@media (max-width:560px) {
  .shell--form .actions>*,.shell--form .actions>form>button { width:100% }
}
`;

export const CONNECTION_STYLES = `
.workspace { display:grid; grid-template-columns:176px minmax(0,1fr); gap:clamp(1.4rem,4vw,3.5rem) }
.workspace-nav { border-right:1px solid var(--line); padding:2rem .8rem 1rem 0; min-width:0 }
.workspace-nav ul { position:sticky; top:1rem; list-style:none; padding:0; margin:0; display:grid; gap:.15rem }
.workspace-nav a,.subnav a { display:flex; align-items:center; min-height:44px; border-radius:7px; color:var(--soft); padding:.45rem .65rem; font-size:.9rem; font-weight:620; text-decoration:none }
.workspace-nav a:hover,.subnav a:hover,.workspace-nav a[aria-current] { background:var(--tint); color:var(--ink) }
.workspace-main,.integration { min-width:0; padding-top:clamp(1.3rem,4.25vw,3.25rem) }
.integration { max-width:960px; margin-inline:auto }
.integration--form { max-width:680px }
.subnav { margin-bottom:1rem }
.subnav a { display:inline-flex; padding-inline:.45rem }
.page-heading { margin-bottom:1.6rem }
.page-heading p { color:var(--soft); margin:.55rem 0 0; max-width:62ch }
.workspace-section { padding-top:1.45rem; margin-top:1.45rem; border-top:1px solid var(--line) }
.workspace-section,.service { scroll-margin-block:1rem }
.workspace-section:focus-visible { outline-offset:5px }
.heading { display:flex; align-items:center; justify-content:space-between; gap:.6rem 1rem; flex-wrap:wrap; margin-bottom:.85rem }
.heading h2,.workspace-section h2 { font-size:1.35rem }
.security-heading { margin-top:1rem }
.heading p { margin:.25rem 0 0 }
.instance { display:grid; gap:.6rem; margin:1rem 0 }
.metadata { display:grid; grid-template-columns:minmax(7.5rem,auto) minmax(0,1fr); gap:.45rem .7rem; margin:.75rem 0; font-size:.9rem }
.metadata dt { color:var(--soft) }
.metadata dd { margin:0 }
.imports { display:flex; flex-wrap:wrap; align-items:start; gap:0 1rem; margin:.6rem 0 0 }
.imports>details { min-width:0 }
.imports>details[open] { flex:1 0 100%; border:1px solid var(--line); background:var(--surface); border-radius:8px; padding:0 1rem 1rem; margin:.3rem 0 }
.filters { display:grid; grid-template-columns:minmax(0,1fr) minmax(10rem,14rem); gap:.75rem; align-items:end }
.filters label { margin:0; color:var(--soft); font-size:.85rem }
.search-label { display:flex; align-items:baseline; justify-content:space-between; gap:.5rem }
.search-shortcut { color:var(--soft); border:1px solid var(--line); background:var(--surface); font-size:.72rem }
#lc-count { margin:.6rem 0; min-height:1.5em; color:var(--soft); font-size:.85rem }
.connection-grid,.provider-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); align-items:start; gap:.85rem }
.provider-grid .card { margin:0 }
.provider-grid h2 { font-size:1.1rem }
.provider-grid form p,.provider-grid details p { color:var(--soft); font-size:.9rem }
.provider-grid details { margin-top:.65rem; border-top:1px solid var(--line) }
.provider-grid form details { margin-top:.3rem; border-top:0 }
.provider-methods + form { margin-top:.7rem }
.connection-grid .service { display:grid; gap:.75rem; margin:0 }
.service:target { outline:2px solid var(--focus); outline-offset:2px }
.service-id,.provider-heading { display:flex; gap:.7rem; align-items:center }
.service-id>div { min-width:0; flex:1 }
.service-id .muted { margin:.18rem 0 0 }
.provider-icon { display:grid; flex:none; place-items:center; width:36px; height:36px; border:1px solid var(--line); border-radius:8px; background:var(--tint); color:var(--accent); font-size:.95rem; font-weight:740 }
.provider-icon { position:relative; overflow:hidden }
.provider-icon img { position:absolute; inset:0; width:100%; height:100%; background:var(--tint) }
.mark-zotero { color:#b4232d; background:#fff1ef }
.microsoft-mark { display:grid; grid-template-columns:repeat(2, 7px); grid-auto-rows:7px; gap:2px }
.microsoft-mark i:nth-child(1) { background:#f25022 }
.microsoft-mark i:nth-child(2) { background:#7fba00 }
.microsoft-mark i:nth-child(3) { background:#00a4ef }
.microsoft-mark i:nth-child(4) { background:#ffb900 }
.mark-generic-1 { background:#e4f5ed; color:#145743 }
.mark-generic-2 { background:#f6ebfe; color:#643388 }
.mark-generic-3 { background:#faefde; color:#68421f }
.icon-settings-link { display:inline-flex; align-items:center; width:fit-content; min-height:44px }
.icon-settings { max-width:34rem }
.icon-settings input[type=file] { max-width:100%; min-height:44px }
.icon-settings button { min-height:44px }
.icon-previews { display:flex; gap:1.25rem; flex-wrap:wrap; margin:.85rem 0 }
.icon-previews p { margin:.35rem 0 0; color:var(--soft); font-size:.85rem }
.icon-previews .provider-icon,.icon-previews canvas { display:grid; width:48px; height:48px; border:1px solid var(--line); border-radius:8px; background-color:var(--tint) }
.icon-settings [role=status]:empty { display:none }
.state { display:inline-flex; align-items:center; gap:.4rem; padding:.23rem .5rem; border-radius:5px; font-size:.79rem; font-weight:650; background:var(--tint); color:var(--soft) }
.state::before { content:""; display:block; width:.42rem; height:.42rem; flex:none; border-radius:50%; background:currentColor }
.state.active { color:var(--ok); background:var(--ok-bg) }
.state.needs_reauth { color:var(--amber); background:var(--caution) }
.service-state { margin:0; display:flex; align-items:center; gap:.55rem; flex-wrap:wrap }
.scope-list { display:flex; flex-wrap:wrap; gap:.3rem; margin:.3rem 0 0; padding:0; list-style:none }
.scope-list code { display:inline-block; max-width:100%; font-size:.79rem; font-weight:500 }
.scope-label { color:var(--soft); margin:0; font-size:.85rem; font-weight:620 }
.service-guidance { margin:0; color:var(--soft); font-size:.88rem }
.service-guidance.attention { color:var(--amber) }
.service-tools { padding-top:.55rem; border-top:1px solid var(--line) }
.service-tools .actions { margin-top:0 }
.service-tools details .actions { margin:.6rem 0 0 }
.service-tools details p { font-size:.9rem; color:var(--soft) }
.activity-list { margin:.8rem 0 0; list-style:none; padding:0 }
.activity-list li { display:flex; justify-content:space-between; flex-wrap:wrap; align-items:baseline; gap:.25rem .8rem; padding:.65rem 0; border-bottom:1px solid var(--line) }
.activity-list time { color:var(--soft); font-size:.85rem }
.passkey-card { margin:.75rem 0 }
body:has(#lc-panel[open]) { overflow:hidden }
dialog { width:min(94vw,38rem); max-height:90vh; max-height:90dvh; padding:0; overflow-wrap:anywhere }
dialog[open] { display:flex; flex-direction:column }
dialog header { padding:1rem 1.2rem; border-bottom:1px solid var(--line) }
#lc-close { float:right; margin-left:.65rem }
#lc-retry { margin-top:1rem }
#lc-content { padding:.2rem 1.2rem 1.3rem; overflow-y:auto; overscroll-behavior:contain }
#lc-destination { display:block; margin:.3rem 0; padding:.6rem }
.lc-contract { border:0; padding:0; margin:1rem 0 }
.lc-contract legend { position:absolute; width:1px; height:1px; overflow:hidden; clip-path:inset(50%) }
#lc-contract-versions { padding-inline-start:1.3rem }
#lc-spec,.lc-schema { white-space:pre-wrap; max-height:14rem; font-size:.87rem }
.lc-check { display:flex; gap:.55rem; align-items:center; min-height:44px; margin-top:.3rem; font-weight:500 }
.lc-check input { flex:none }
.lc-link { display:inline-flex; align-items:center; min-height:44px; padding:.65rem 1rem; border-radius:7px; background:var(--brand); color:var(--on-brand); text-decoration:none }
#lc-status:empty { display:none }
dialog::backdrop { background:#14111bb3 }
#lc-steps { color:var(--accent); margin:.5rem 0; font-weight:600 }
#lc-operations { margin:1rem 0 .4rem; border:1px solid var(--line); list-style:none; padding:0; border-radius:8px; overflow:auto; max-height:14rem }
#lc-operations li { padding:.7rem; font-size:.92rem }
#lc-operations li:nth-child(odd),#lc-status:not(:empty) { background:var(--tint) }
#lc-status:not(:empty) { border-left:3px solid var(--accent); padding:.65rem }
#lc-status.error { color:var(--danger); border-color:var(--danger) }
[data-graph-device] { padding:1.15rem; background:var(--surface); border:1px solid var(--line); border-radius:12px }
dialog [data-graph-device] { border:0; border-radius:0; overflow-y:auto }
[data-device-code] { display:block; width:fit-content; margin:.35rem 0 1rem; padding:.45rem .65rem; font-size:1.45rem; letter-spacing:.06em }
[data-device-status] { color:var(--soft); margin-bottom:0 }
@media(max-width:1000px) {
  .workspace { grid-template-columns:144px minmax(0,1fr); gap:1.3rem }
}
@media(max-width:820px) {
  .workspace { display:block }
  .workspace-nav { padding:.4rem 0; border-right:0; border-bottom:1px solid var(--line) }
  .workspace-nav ul { display:flex; flex-wrap:wrap }
}
@media(max-width:610px) {
  .connection-grid,.provider-grid { grid-template-columns:minmax(0,1fr) }
}
@media(max-width:470px) {
  #lc-panel header { padding:.85rem }
  #lc-content { padding-inline:.85rem }
  #lc-panel .actions > button,#lc-download,#lc-retry { width:100%; justify-content:center }
  .filters { grid-template-columns:minmax(0,1fr) }
  .search-shortcut { display:none }
  .metadata { grid-template-columns:minmax(0,1fr); gap:.1rem }
  .metadata dd { margin-bottom:.4rem }
  .activity-list li { display:block }
  .activity-list time { display:block }
  .imports { display:block }
}
@media(max-height:480px) {
  #lc-panel[open] { display:block; overflow-y:auto; overscroll-behavior:contain }
  #lc-content { overflow:visible }
}
`;
