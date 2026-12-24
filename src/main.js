import './style.css';

const app = document.querySelector('#app');
const state = { file: null, result: null, busy: false };
const esc = s => String(s).replace(/[&<>\"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));
const size = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n/1024).toFixed(1)} KB` : `${(n/1048576).toFixed(2)} MB`;

function render() {
  app.innerHTML = `
    <div class="shell">
      <header><div class="brand"><span class="mark">A</span><div><b>AUREX</b><small>AI SECURITY</small></div></div><span class="status">● SYSTEM ONLINE</span></header>
      <main>
        <div class="eyebrow">FILE SECURITY INTELLIGENCE</div>
        <h1>Проверяйте файлы.<br><em>Защищайте устройство.</em></h1>
        <p class="lead">Анализ APK, игр, архивов и документов на признаки цифровых угроз.</p>
        <section class="panel"><div class="panel-title"><div><small>ГЛАВНЫЙ ИНСТРУМЕНТ</small><h2>Проверка файла</h2></div><span class="symbol">⌕</span></div>
          <label class="drop" for="file"><span class="upload">↑</span><b>Выберите файл для анализа</b><span>APK · ZIP · RAR · PDF · EXE и другие</span><small>Файл пока обрабатывается только на устройстве</small></label>
          <input id="file" type="file" hidden>
          <div id="chosen" class="chosen" ${state.file ? '' : 'hidden'}></div>
          <button id="scan" ${state.file && !state.busy ? '' : 'disabled'}>${state.busy ? 'АНАЛИЗ...' : 'ПРОВЕРИТЬ ФАЙЛ'} <span>→</span></button>
          <div id="result" class="result" ${state.result ? '' : 'hidden'}></div>
        </section>
        <div class="section-label">ВОЗМОЖНОСТИ <span>ДОРОЖНАЯ КАРТА</span></div>
        <div class="grid"><article><i>▤</i><b>APK Scanner</b><p>Разбор приложений, разрешений и подписи.</p></article><article><i>▣</i><b>File Scanner</b><p>Хеши, типы файлов и анализ архивов.</p></article><article><i>⬡</i><b>Threat Intel</b><p>Сверка с базами известных угроз.</p></article><article><i>✳</i><b>AI Analysis</b><p>Понятное объяснение найденных признаков.</p></article></div>
        <aside><b>Важно</b><p>Это стартовая версия. Сейчас она получает размер и SHA-256 файла. Полноценное обнаружение вирусов, проверка APK и базы угроз ещё не подключены.</p></aside>
      </main>
      <footer><span class="active">⌕<small>Сканер</small></span><span>◷<small>История</small></span><span>⬡<small>Защита</small></span></footer>
    </div>`;
  document.querySelector('#file').addEventListener('change', e => { state.file = e.target.files[0] || null; state.result = null; render(); });
  const drop = document.querySelector('.drop');
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('drag'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
  drop.addEventListener('drop', e => { e.preventDefault(); state.file = e.dataTransfer.files[0] || null; state.result = null; render(); });
  if (state.file) { const el = document.querySelector('#chosen'); el.hidden = false; el.innerHTML = `<b>${esc(state.file.name)}</b><span>${size(state.file.size)}</span><button id="remove">×</button>`; document.querySelector('#remove').onclick = () => { state.file = null; state.result = null; render(); }; }
  document.querySelector('#scan').onclick = scan;
  if (state.result) { const r = document.querySelector('#result'); r.hidden = false; r.innerHTML = state.result.error || `<b>Базовый анализ завершён</b><p>Размер: ${state.result.size}</p><p>SHA-256: <code>${state.result.hash}</code></p><p class="warning">Это не антивирусное заключение. Проверка по базам угроз и анализ содержимого ещё не подключены.</p>`; }
}
async function scan() {
  if (!state.file || state.busy) return;
  state.busy = true; render();
  try { const data = await state.file.arrayBuffer(); const hash = await crypto.subtle.digest('SHA-256', data); state.result = {size:size(state.file.size),hash:[...new Uint8Array(hash)].map(x=>x.toString(16).padStart(2,'0')).join('')}; }
  catch { state.result = {error:'Не удалось прочитать файл.'}; }
  state.busy = false; render();
}
render();