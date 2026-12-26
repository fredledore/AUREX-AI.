import { sha256File } from './sha256.js';

const MAX_ARCHIVE_BUFFER_BYTES = 500 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES = 5000;
const MAX_STRING_SCAN_BYTES = 8 * 1024 * 1024;

const SIGNATURE_RULES = [
  { id: 'win-process-injection', severity: 'medium', title: 'Возможность внедрения в процесс Windows', patterns: [/VirtualAllocEx/i, /WriteProcessMemory/i, /CreateRemoteThread/i], explanation: 'Эти API могут использоваться для внедрения кода в другой процесс. Сами по себе они встречаются и в легитимных отладчиках, установщиках и защитном ПО.' },
  { id: 'encoded-powershell', severity: 'medium', title: 'Команда PowerShell с кодированием', patterns: [/powershell(?:\.exe)?\s+-[^\r\n]{0,40}?(?:enc|encodedcommand)\b/i], explanation: 'Кодированная команда затрудняет просмотр сценария. Для вывода о вредоносности нужен анализ декодированного содержимого и контекста запуска.' },
  { id: 'credential-access', severity: 'low', title: 'Строки, связанные с доступом к учётным данным', patterns: [/Login Data/i, /Local State/i, /passwords?\.txt/i, /credential[s]?/i], explanation: 'Строки могут указывать на работу с хранилищами учётных данных, но могут также быть частью легитимной функции импорта или резервного копирования.' },
  { id: 'dynamic-code', severity: 'medium', title: 'Динамическая загрузка или выполнение кода', patterns: [/DexClassLoader/i, /PathClassLoader/i, /System\.loadLibrary/i, /Runtime\.getRuntime\(\)\.exec/i, /ProcessBuilder/i], explanation: 'Динамическая загрузка и запуск процессов требуют внимания: важно проверить источник загружаемого кода и вызывающий метод.' },
  { id: 'accessibility-service', severity: 'medium', title: 'Использование Android Accessibility Service', patterns: [/BIND_ACCESSIBILITY_SERVICE/i, /AccessibilityService/i], explanation: 'Службы специальных возможностей могут законно помогать пользователям, но при злоупотреблении способны наблюдать за действиями и взаимодействовать с интерфейсом.' },
  { id: 'overlay-permission', severity: 'medium', title: 'Разрешение отображения поверх других окон', patterns: [/SYSTEM_ALERT_WINDOW/i, /TYPE_APPLICATION_OVERLAY/i], explanation: 'Оверлеи применяются в чат-пузырях и вспомогательных интерфейсах, но могут использоваться для фишинговых окон.' },
  { id: 'install-packages', severity: 'medium', title: 'Возможность инициировать установку пакетов', patterns: [/REQUEST_INSTALL_PACKAGES/i, /PackageInstaller/i], explanation: 'Приложение может запускать установку APK. Проверьте, откуда оно получает пакеты и запрашивает ли подтверждение пользователя.' },
  { id: 'boot-persistence', severity: 'medium', title: 'Запуск после загрузки устройства', patterns: [/RECEIVE_BOOT_COMPLETED/i, /BOOT_COMPLETED/i], explanation: 'Автозапуск бывает нужен мессенджерам и системным службам, но также может обеспечивать устойчивость нежелательного ПО.' },
  { id: 'shell-download', severity: 'medium', title: 'Сочетание командной оболочки и сетевой загрузки', patterns: [/(?:curl|wget)[^\r\n]{0,120}(?:\||&&|;)[^\r\n]{0,80}(?:sh|bash)/i, /\/bin\/sh\s+-c/i], explanation: 'Загрузка данных с последующей передачей в оболочку опасна при недоверенном источнике. Проверьте URL, подпись и контекст выполнения.' },
  { id: 'base64-decoder', severity: 'low', title: 'Присутствует декодирование Base64', patterns: [/fromBase64String/i, /atob\s*\(/i], explanation: 'Base64 часто используется для обычной упаковки данных. Значимость зависит от того, что именно декодируется и как результат используется.' }
];

const APK_PERMISSION_RULES = [
  { token: 'android.permission.READ_SMS', severity: 'medium', title: 'Чтение SMS' },
  { token: 'android.permission.RECEIVE_SMS', severity: 'medium', title: 'Получение SMS' },
  { token: 'android.permission.SEND_SMS', severity: 'medium', title: 'Отправка SMS' },
  { token: 'android.permission.READ_CALL_LOG', severity: 'medium', title: 'Чтение журнала звонков' },
  { token: 'android.permission.READ_CONTACTS', severity: 'medium', title: 'Чтение контактов' },
  { token: 'android.permission.RECORD_AUDIO', severity: 'medium', title: 'Доступ к микрофону' },
  { token: 'android.permission.CAMERA', severity: 'low', title: 'Доступ к камере' },
  { token: 'android.permission.ACCESS_FINE_LOCATION', severity: 'medium', title: 'Точная геолокация' },
  { token: 'android.permission.REQUEST_INSTALL_PACKAGES', severity: 'medium', title: 'Запрос установки приложений' },
  { token: 'android.permission.SYSTEM_ALERT_WINDOW', severity: 'medium', title: 'Отображение поверх других окон' },
  { token: 'android.permission.BIND_ACCESSIBILITY_SERVICE', severity: 'medium', title: 'Служба специальных возможностей' }
];

function hex(bytes, max = 16) {
  return Array.from(bytes.slice(0, max), value => value.toString(16).padStart(2, '0')).join(' ').toUpperCase();
}

function readU16(view, offset) {
  return offset >= 0 && offset + 2 <= view.byteLength ? view.getUint16(offset, true) : 0;
}

function readU32(view, offset) {
  return offset >= 0 && offset + 4 <= view.byteLength ? view.getUint32(offset, true) : 0;
}

function decode(bytes, offset = 0, length = bytes.length - offset) {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(offset, offset + length));
}

function findBytes(bytes, signature) {
  for (let i = 0; i <= bytes.length - signature.length; i += 1) {
    let found = true;
    for (let j = 0; j < signature.length; j += 1) {
      if (bytes[i + j] !== signature[j]) { found = false; break; }
    }
    if (found) return i;
  }
  return -1;
}

function getPrintableStrings(bytes, baseOffset = 0, minLength = 5) {
  const result = [];
  let start = -1;
  for (let i = 0; i < bytes.length; i += 1) {
    const value = bytes[i];
    const printable = value === 9 || value === 10 || value === 13 || (value >= 32 && value <= 126);
    if (printable) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      if (i - start >= minLength) result.push({ text: decode(bytes, start, i - start).replace(/\s+/g, ' ').trim(), offset: baseOffset + start });
      start = -1;
    }
  }
  if (start >= 0 && bytes.length - start >= minLength) result.push({ text: decode(bytes, start).replace(/\s+/g, ' ').trim(), offset: baseOffset + start });
  return result;
}

function getUtf16LeStrings(bytes, baseOffset = 0, minLength = 5) {
  const result = [];
  let start = -1;
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    const value = bytes[i] | (bytes[i + 1] << 8);
    const printable = value === 9 || value === 10 || value === 13 || (value >= 32 && value <= 126) || value >= 0x400;
    if (printable) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      if ((i - start) / 2 >= minLength) {
        const text = new TextDecoder('utf-16le', { fatal: false }).decode(bytes.subarray(start, i)).replace(/\s+/g, ' ').trim();
        result.push({ text, offset: baseOffset + start });
      }
      start = -1;
    }
  }
  if (start >= 0 && (bytes.length - start) / 2 >= minLength) {
    const text = new TextDecoder('utf-16le', { fatal: false }).decode(bytes.subarray(start)).replace(/\s+/g, ' ').trim();
    result.push({ text, offset: baseOffset + start });
  }
  return result;
}

export function detectFileType(fileName, bytes) {
  const name = fileName.toLowerCase();
  const starts = (...values) => values.some(value => value.every((byte, index) => bytes[index] === byte));
  if (starts([0x50, 0x4b, 0x03, 0x04], [0x50, 0x4b, 0x05, 0x06], [0x50, 0x4b, 0x07, 0x08])) return { id: 'zip', label: 'ZIP / контейнер', family: 'archive' };
  if (starts([0x4d, 0x5a])) return { id: 'pe', label: 'Windows PE (EXE/DLL)', family: 'executable' };
  if (starts([0x7f, 0x45, 0x4c, 0x46])) return { id: 'elf', label: 'ELF / Linux executable', family: 'executable' };
  if (starts([0x25, 0x50, 0x44, 0x46])) return { id: 'pdf', label: 'PDF document', family: 'document' };
  if (starts([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return { id: 'rar', label: 'RAR archive', family: 'archive' };
  if (starts([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { id: '7z', label: '7-Zip archive', family: 'archive' };
  if (starts([0x1f, 0x8b])) return { id: 'gzip', label: 'GZIP archive', family: 'archive' };
  if (starts([0x89, 0x50, 0x4e, 0x47])) return { id: 'png', label: 'PNG image', family: 'image' };
  if (starts([0xff, 0xd8, 0xff])) return { id: 'jpeg', label: 'JPEG image', family: 'image' };
  if (starts([0x4f, 0x67, 0x67, 0x53])) return { id: 'ogg', label: 'OGG media', family: 'media' };
  if (starts([0x49, 0x44, 0x33]) || (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0)) return { id: 'mp3', label: 'MP3 audio', family: 'media' };
  if (starts([0x52, 0x49, 0x46, 0x46]) && decode(bytes, 8, 4) === 'WEBP') return { id: 'webp', label: 'WebP image', family: 'image' };
  if (starts([0x00, 0x61, 0x73, 0x6d])) return { id: 'wasm', label: 'WebAssembly module', family: 'executable' };
  if (name.endsWith('.apk')) return { id: 'apk-unknown', label: 'APK (сигнатура не подтверждена)', family: 'android' };
  if (name.endsWith('.dex')) return { id: 'dex', label: 'Dalvik DEX', family: 'android' };
  if (name.endsWith('.json')) return { id: 'json', label: 'JSON text', family: 'text' };
  if (name.endsWith('.js') || name.endsWith('.mjs')) return { id: 'javascript', label: 'JavaScript source', family: 'text' };
  if (name.endsWith('.html') || name.endsWith('.htm')) return { id: 'html', label: 'HTML document', family: 'text' };
  if (name.endsWith('.xml')) return { id: 'xml', label: 'XML document', family: 'text' };
  if (name.endsWith('.txt') || name.endsWith('.log') || name.endsWith('.sh') || name.endsWith('.ps1')) return { id: 'text', label: 'Text / script', family: 'text' };
  if (name.endsWith('.docm') || name.endsWith('.xlsm') || name.endsWith('.pptm')) return { id: 'office-macro', label: 'Office document with macro extension', family: 'office' };
  return { id: 'unknown', label: 'Неизвестный формат', family: 'unknown' };
}

async function parseZipBlob(blob) {
  const tailStart = Math.max(0, blob.size - 65557);
  const tail = new Uint8Array(await blob.slice(tailStart).arrayBuffer());
  const view = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i -= 1) {
    if (readU32(view, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return { valid: false, entries: [], note: 'Не найдена запись конца ZIP-каталога.' };
  const disk = readU16(view, eocd + 4);
  const directoryDisk = readU16(view, eocd + 6);
  const diskEntries = readU16(view, eocd + 8);
  const total = readU16(view, eocd + 10);
  const directorySize = readU32(view, eocd + 12);
  const directoryOffset = readU32(view, eocd + 16);
  if (disk || directoryDisk || diskEntries !== total) return { valid: false, entries: [], note: 'Многотомные ZIP-архивы пока не поддерживаются.' };
  if (total === 0xffff || directorySize === 0xffffffff || directoryOffset === 0xffffffff) {
    return { valid: false, entries: [], note: 'ZIP64 требует отдельного расширенного парсера; каталог не был проверен.' };
  }
  const maxDirectoryBytes = 32 * 1024 * 1024;
  if (directorySize > maxDirectoryBytes || directoryOffset + directorySize > blob.size) {
    return { valid: false, entries: [], note: 'ZIP-каталог превышает безопасный лимит чтения или выходит за границы файла.' };
  }
  const directory = new Uint8Array(await blob.slice(directoryOffset, directoryOffset + directorySize).arrayBuffer());
  const directoryView = new DataView(directory.buffer, directory.byteOffset, directory.byteLength);
  const entries = [];
  let cursor = 0;
  for (let index = 0; index < Math.min(total, MAX_ARCHIVE_ENTRIES); index += 1) {
    if (cursor + 46 > directory.length || readU32(directoryView, cursor) !== 0x02014b50) break;
    const flags = readU16(directoryView, cursor + 8);
    const method = readU16(directoryView, cursor + 10);
    const compressedSize = readU32(directoryView, cursor + 20);
    const uncompressedSize = readU32(directoryView, cursor + 24);
    const nameLength = readU16(directoryView, cursor + 28);
    const extraLength = readU16(directoryView, cursor + 30);
    const commentLength = readU16(directoryView, cursor + 32);
    const localOffset = readU32(directoryView, cursor + 42);
    const end = cursor + 46 + nameLength + extraLength + commentLength;
    if (end > directory.length) break;
    const entryName = decode(directory, cursor + 46, nameLength);
    entries.push({ name: entryName, flags, encrypted: Boolean(flags & 1), method, compressedSize, uncompressedSize, localOffset });
    cursor = end;
  }
  const names = entries.map(entry => entry.name.toLowerCase());
  return {
    valid: entries.length > 0 || total === 0,
    total,
    entries,
    truncated: total > entries.length,
    apkLike: names.includes('androidmanifest.xml') && names.some(name => /^classes(?:\d+)?\.dex$/.test(name)),
    officeMacros: names.some(name => name.endsWith('vbaproject.bin')),
    hasManifest: names.includes('androidmanifest.xml'),
    note: total > entries.length ? 'Показаны первые ' + entries.length + ' записей из ' + total + '.' : ''
  };
}

async function readZipEntry(blob, entry, maxOutputBytes = 16 * 1024 * 1024) {
  if (!Number.isSafeInteger(entry.localOffset) || entry.localOffset < 0 || entry.localOffset + 30 > blob.size) return null;
  if (!Number.isSafeInteger(entry.compressedSize) || !Number.isSafeInteger(entry.uncompressedSize)) return null;
  if (entry.encrypted || entry.uncompressedSize > maxOutputBytes || entry.compressedSize > maxOutputBytes) return null;
  const header = new Uint8Array(await blob.slice(entry.localOffset, entry.localOffset + 30).arrayBuffer());
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  if (readU32(view, 0) !== 0x04034b50) return null;
  const nameLength = readU16(view, 26);
  const extraLength = readU16(view, 28);
  const start = entry.localOffset + 30 + nameLength + extraLength;
  const end = start + entry.compressedSize;
  if (start < entry.localOffset || end < start || end > blob.size) return null;
  const compressedBlob = blob.slice(start, end);
  if (entry.method === 0) return new Uint8Array(await compressedBlob.arrayBuffer());
  if (entry.method !== 8 || typeof DecompressionStream === 'undefined') return null;
  try {
    const stream = compressedBlob.stream().pipeThrough(new DecompressionStream('deflate-raw'));
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > maxOutputBytes || total > entry.uncompressedSize) {
        await reader.cancel('ZIP entry exceeds the extraction limit');
        return null;
      }
      chunks.push(part.value);
    }
    const output = new Uint8Array(total);
    let cursor = 0;
    for (const chunk of chunks) { output.set(chunk, cursor); cursor += chunk.byteLength; }
    return output;
  } catch { return null; }
}

async function scanNestedArchive(blob, archive, prefix, depth, budget, findings) {
  if (depth > 3 || !archive?.valid) return;
  for (const entry of archive.entries) {
    if (budget.entries >= 5000) { budget.limited = true; return; }
    budget.entries += 1;
    const source = prefix ? prefix + '!' + entry.name : entry.name;
    const traversal = /(^|\/)\.\.(\/|$)/.test(entry.name);
    if (traversal) {
      addFinding(findings, { id: 'archive-path-traversal', severity: 'medium', title: 'Путь с выходом за пределы каталога', explanation: 'Имя элемента содержит сегмент ../. При небезопасной распаковке это может привести к записи за пределами целевой папки.', source, offset: entry.localOffset, evidence: entry.name, kind: 'archive-entry' });
    }
    if (entry.encrypted) {
      addFinding(findings, { id: 'zip-encrypted-entry', severity: 'info', title: 'Запись архива зашифрована', explanation: 'Элемент нельзя проверить без пароля; результат анализа неполный.', source, offset: entry.localOffset, evidence: 'Зашифрованная ZIP-запись', kind: 'archive-entry' });
      continue;
    }
    if (entry.uncompressedSize > 16 * 1024 * 1024 || entry.compressedSize > 16 * 1024 * 1024) {
      budget.limited = true;
      continue;
    }
    if (budget.bytes + entry.uncompressedSize > 128 * 1024 * 1024) { budget.limited = true; return; }
    const bytes = await readZipEntry(blob, entry, 16 * 1024 * 1024);
    if (!bytes) { budget.limited = true; continue; }
    budget.bytes += bytes.byteLength;
    const memberType = detectFileType(entry.name, bytes);
    if (memberType.id === 'zip') {
      if (depth >= 3) { budget.limited = true; continue; }
      const nestedBlob = new Blob([bytes]);
      const nested = await parseZipBlob(nestedBlob);
      if (nested.valid) {
        addFinding(findings, { id: 'nested-archive', severity: 'info', title: 'Обнаружен вложенный архив', explanation: 'Вложенный контейнер распознан по сигнатуре содержимого; его каталог и доступные элементы проверяются рекурсивно.', source, offset: entry.localOffset, evidence: nested.total + ' записей', kind: 'structure' });
        await scanNestedArchive(nestedBlob, nested, source, depth + 1, budget, findings);
      } else {
        addFinding(findings, { id: 'nested-archive-unreadable', severity: 'info', title: 'Вложенный архив не удалось разобрать', explanation: 'Контейнер распознан по сигнатуре, но его каталог не прошёл структурную проверку.', source, offset: entry.localOffset, evidence: nested.note || 'Некорректный ZIP', kind: 'limitation' });
      }
      continue;
    }
    const strings = [...getPrintableStrings(bytes, 0, 5), ...getUtf16LeStrings(bytes, 0, 6)];
    scanStrings(strings, source, findings);
    if (memberType.id === 'pdf') inspectPdf(bytes, findings);
    if (memberType.id === 'pe') inspectPe(bytes, findings);
    if (memberType.id === 'office-macro') {
      addFinding(findings, { id: 'office-macro-extension', severity: 'medium', title: 'Формат Office с поддержкой макросов', explanation: 'Элемент использует формат Office с поддержкой макросов; проверка VBA-кода требует отдельного парсера.', source, offset: entry.localOffset, evidence: entry.name, kind: 'structure' });
    }
    if (/\.(exe|dll|scr|bat|cmd|ps1|vbs|js|jar|apk|dex)$/i.test(entry.name)) {
      addFinding(findings, { id: 'archive-executable', severity: 'low', title: 'Исполняемый или сценарный файл внутри архива', explanation: 'Архив содержит исполняемый или сценарный файл. Его наличие само по себе не доказывает вредоносность.', source, offset: entry.localOffset, evidence: entry.name, kind: 'archive-entry' });
    }
  }
}

function addFinding(findings, finding) {
  // One card per indicator and analysis kind. Repeated string hits are aggregated,
  // rather than flooding the report with near-identical rows.
  const key = finding.id + ':' + (finding.kind || 'general');
  const existing = findings.find(item => item.key === key);
  if (existing) {
    existing.occurrences = (existing.occurrences || 1) + 1;
    if (finding.source && !(existing.sources || []).includes(finding.source)) {
      existing.sources = [...(existing.sources || [existing.source]), finding.source].slice(0, 5);
    }
    return;
  }
  findings.push({ ...finding, key, occurrences: 1, sources: finding.source ? [finding.source] : [] });
}

function scanStrings(strings, source, findings) {
  for (const item of strings) {
    for (const rule of SIGNATURE_RULES) {
      const matchCount = Math.max(0, ...rule.patterns.map(pattern => {
        const matcher = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g');
        let count = 0;
        while (matcher.exec(item.text)) {
          count += 1;
          if (matcher.lastIndex === 0) matcher.lastIndex += 1;
        }
        return count;
      }));
      for (let match = 0; match < matchCount; match += 1) addFinding(findings, {
        id: rule.id, severity: rule.severity, title: rule.title, explanation: rule.explanation,
        source, offset: item.offset, evidence: item.text.slice(0, 220), kind: 'string'
      });
    }
  }
}

function inspectPe(bytes, findings) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const peOffset = readU32(view, 0x3c);
  if (peOffset < 0x40 || peOffset + 24 > bytes.length || decode(bytes, peOffset, 4) !== 'PE\u0000\u0000') {
    addFinding(findings, { id: 'pe-invalid', severity: 'info', title: 'Заголовок PE не подтверждён', explanation: 'Файл начинается с MZ, но корректная сигнатура PE не найдена в ожидаемом месте.', source: 'Заголовок файла', offset: 0, evidence: 'MZ + e_lfanew=' + peOffset, kind: 'structure' });
    return { valid: false, sections: [], imports: [] };
  }
  const sectionCount = readU16(view, peOffset + 6);
  const optionalSize = readU16(view, peOffset + 20);
  const optionalOffset = peOffset + 24;
  const magic = readU16(view, optionalOffset);
  const directoryOffset = optionalOffset + (magic === 0x20b ? 112 : 96);
  const sectionsOffset = optionalOffset + optionalSize;
  const sections = [];
  for (let i = 0; i < Math.min(sectionCount, 96); i += 1) {
    const at = sectionsOffset + i * 40;
    if (at + 40 > bytes.length) break;
    const name = decode(bytes, at, 8).replace(/\0/g, '');
    sections.push({ name, virtualSize: readU32(view, at + 8), virtualAddress: readU32(view, at + 12), rawSize: readU32(view, at + 16), rawOffset: readU32(view, at + 20), characteristics: readU32(view, at + 36) });
  }
  const mapRva = rva => {
    const section = sections.find(item => rva >= item.virtualAddress && rva < item.virtualAddress + Math.max(item.virtualSize, item.rawSize));
    return section ? section.rawOffset + (rva - section.virtualAddress) : rva;
  };
  const imports = [];
  const importRva = readU32(view, directoryOffset + 8);
  const importOffset = mapRva(importRva);
  if (importRva && importOffset > 0 && importOffset < bytes.length) {
    for (let i = 0; i < 128; i += 1) {
      const at = importOffset + i * 20;
      if (at + 20 > bytes.length) break;
      const nameRva = readU32(view, at + 12);
      if (!nameRva) break;
      const nameOffset = mapRva(nameRva);
      if (nameOffset >= bytes.length) continue;
      let end = nameOffset;
      while (end < Math.min(bytes.length, nameOffset + 260) && bytes[end] !== 0) end += 1;
      const dll = decode(bytes, nameOffset, end - nameOffset);
      if (dll) imports.push(dll);
    }
  }
  if (sections.some(item => item.name.toLowerCase() === '.upx0' || item.name.toLowerCase() === '.upx1')) {
    addFinding(findings, { id: 'pe-packer-section', severity: 'medium', title: 'Обнаружены секции, похожие на UPX', explanation: 'Упаковка может использоваться для уменьшения размера и защиты программы, но также затрудняет статический анализ. Это не является доказательством вредоносности.', source: 'Таблица секций PE', offset: sectionsOffset, evidence: sections.filter(item => /^\.upx/i.test(item.name)).map(item => item.name).join(', '), kind: 'structure' });
  }
  return { valid: true, machine: readU16(view, peOffset + 4), sectionCount, sections, imports };
}

function inspectPdf(bytes, findings) {
  const strings = getPrintableStrings(bytes, 0, 4);
  const rules = [
    { pattern: /\/JavaScript\b|\/JS\b/, id: 'pdf-javascript', title: 'JavaScript внутри PDF', severity: 'medium', explanation: 'PDF может содержать встроенный JavaScript. Это используется в интерактивных документах, но также встречается в эксплойтах.' },
    { pattern: /\/OpenAction\b|\/AA\b/, id: 'pdf-auto-action', title: 'Автоматическое действие PDF', severity: 'medium', explanation: 'Документ содержит маркеры автоматического или дополнительного действия. Требуется проверка связанного объекта и сценария.' },
    { pattern: /\/Launch\b/, id: 'pdf-launch', title: 'Действие Launch в PDF', severity: 'medium', explanation: 'Launch может инициировать открытие внешнего приложения или файла. Нужен анализ конкретного объекта PDF.' },
    { pattern: /\/EmbeddedFile\b|\/Filespec\b/, id: 'pdf-embedded', title: 'Встроенное вложение в PDF', severity: 'low', explanation: 'PDF содержит ссылку на встроенный файл. Само наличие вложения не означает угрозу.' }
  ];
  for (const item of strings) for (const rule of rules) if (rule.pattern.test(item.text)) {
    addFinding(findings, { id: rule.id, severity: rule.severity, title: rule.title, explanation: rule.explanation, source: 'PDF stream', offset: item.offset, evidence: item.text.slice(0, 180), kind: 'string' });
    break;
  }
}

function severityScore(findings) {
  return findings.reduce((score, item) => score + (item.severity === 'high' ? 28 : item.severity === 'medium' ? 13 : item.severity === 'low' ? 4 : 0), 0);
}

export async function analyzeFile(file, onProgress = () => {}) {
  const findings = [];
  const firstChunk = new Uint8Array(await file.slice(0, Math.min(file.size, MAX_STRING_SCAN_BYTES)).arrayBuffer());
  onProgress({ stage: 'hash', progress: 18, detail: 'Потоковое вычисление SHA-256' });
  const sha256 = await sha256File(file);
  let type = detectFileType(file.name, firstChunk);
  const archiveCanBeParsed = type.id === 'zip' && file.size <= MAX_ARCHIVE_BUFFER_BYTES;
  // ZIP central directories and members are read by Blob slices; the full archive is never copied into WebView memory.
  const fullBytes = firstChunk;
  onProgress({ stage: 'structure', progress: 38, detail: 'Определение структуры файла' });

  let archive = null;
  let pe = null;
  let archiveBudgetLimited = false;
  if (type.id === 'zip' && archiveCanBeParsed) {
    archive = await parseZipBlob(file);
    if (archive.valid) {
      if (archive.apkLike) {
        type = { id: 'apk', label: 'Android APK', family: 'android' };
        const dexEntries = archive.entries.filter(entry => /^classes(?:\d+)?\.dex$/.test(entry.name)).slice(0, 4);
        for (const dexEntry of dexEntries) {
          if (dexEntry.uncompressedSize > 16 * 1024 * 1024) continue;
          const dexBytes = await readZipEntry(file, dexEntry, 16 * 1024 * 1024);
          if (dexBytes) {
            const dexStrings = [...getPrintableStrings(dexBytes.subarray(0, MAX_STRING_SCAN_BYTES), 0, 5), ...getUtf16LeStrings(dexBytes.subarray(0, MAX_STRING_SCAN_BYTES), 0, 6)];
            scanStrings(dexStrings, dexEntry.name, findings);
          }
        }
      }
      const suspicious = archive.entries.filter(entry => /(^|\/)\.\.(\/|$)/.test(entry.name) || /\.(pdf|jpg|png|txt|docx?)\.(exe|scr|bat|cmd|js|vbs)$/i.test(entry.name) || /\.(exe|dll|scr|bat|cmd|ps1|vbs|js)$/i.test(entry.name));
      for (const entry of suspicious.slice(0, 30)) {
        const pathTraversal = /(^|\/)\.\.(\/|$)/.test(entry.name);
        addFinding(findings, { id: pathTraversal ? 'archive-path-traversal' : 'archive-executable', severity: pathTraversal ? 'medium' : 'low', title: pathTraversal ? 'Путь с выходом за пределы каталога' : 'Исполняемый или сценарный файл внутри архива', explanation: pathTraversal ? 'Имя элемента содержит сегмент ../. При небезопасной распаковке это может привести к записи за пределами целевой папки.' : 'Архив содержит исполняемый или сценарный файл. Его наличие само по себе не доказывает вредоносность.', source: entry.name, offset: entry.localOffset, evidence: entry.name, kind: 'archive-entry' });
      }
      for (const entry of archive.entries.filter(item => item.encrypted).slice(0, 20)) {
        addFinding(findings, { id: 'zip-encrypted-entry', severity: 'info', title: 'Запись архива зашифрована', explanation: 'Файл нельзя проверить без пароля; результат анализа архива неполный.', source: entry.name, offset: entry.localOffset, evidence: 'ZIP general purpose bit flag: encrypted', kind: 'archive-entry' });
      }
      if (archive.officeMacros) addFinding(findings, { id: 'office-vba', severity: 'medium', title: 'В архиве Office найден проект VBA', explanation: 'Макросы могут автоматизировать документы и также использоваться для запуска команд или загрузки содержимого. Требуется извлечение и анализ модулей VBA.', source: 'vbaProject.bin', offset: 0, evidence: 'xl/vbaProject.bin or word/vbaProject.bin', kind: 'archive-entry' });
      if (archive.apkLike) addFinding(findings, { id: 'apk-container', severity: 'info', title: 'Подтверждена структура Android APK', explanation: 'Найден AndroidManifest.xml и один или несколько DEX-файлов. Это подтверждает структуру пакета, но ещё не означает, что код разобран полностью.', source: 'ZIP directory', offset: 0, evidence: 'AndroidManifest.xml + classes*.dex', kind: 'structure' });
      const manifest = archive.entries.find(entry => entry.name === 'AndroidManifest.xml');
      if (manifest && manifest.uncompressedSize <= 4 * 1024 * 1024) {
        const manifestBytes = await readZipEntry(file, manifest, 4 * 1024 * 1024);
        if (manifestBytes) {
          const manifestStrings = [...getPrintableStrings(manifestBytes, 0, 4), ...getUtf16LeStrings(manifestBytes, 0, 4)];
          for (const permission of APK_PERMISSION_RULES) {
            const found = manifestStrings.find(item => item.text.includes(permission.token));
            if (found) addFinding(findings, { id: 'apk-permission-' + permission.token.split('.').pop().toLowerCase(), severity: permission.severity, title: 'Разрешение: ' + permission.title, explanation: 'Разрешение найдено в строковом пуле AndroidManifest.xml. Нужно сопоставить его с функциями приложения и запросом разрешения у пользователя.', source: 'AndroidManifest.xml', offset: found.offset, evidence: found.text.slice(0, 180), kind: 'permission' });
          }
        }
      }
    }
  }
  if (type.id === 'zip' && archive?.valid) {
    const budget = { entries: 0, bytes: 0, limited: false };
    await scanNestedArchive(file, archive, '', 0, budget, findings);
    archiveBudgetLimited = budget.limited;
    if (budget.limited) findings.push({ id: 'archive-scan-budget', severity: 'info', title: 'Достигнут лимит глубокого анализа архива', explanation: 'Для защиты памяти и времени проверки дальнейшая распаковка ограничена общим бюджетом 128 МБ и глубиной до 3 уровней.', source: 'Лимиты анализатора', offset: 0, evidence: budget.entries + ' элементов; ' + budget.bytes + ' байт распаковано', kind: 'limitation' });
  }
  if (type.id === 'pe') pe = inspectPe(fullBytes, findings);
  if (type.id === 'pdf') inspectPdf(firstChunk, findings);
  onProgress({ stage: 'indicators', progress: 65, detail: 'Поиск статических индикаторов' });
  const strings = [...getPrintableStrings(firstChunk, 0, 5), ...getUtf16LeStrings(firstChunk, 0, 6)];
  scanStrings(strings, file.name, findings);
  if (type.id === 'office-macro') addFinding(findings, { id: 'office-macro-extension', severity: 'medium', title: 'Формат Office с поддержкой макросов', explanation: 'Расширение .docm/.xlsm/.pptm допускает макросы. Проверка VBA-кода требует распаковки OOXML и отдельного парсера.', source: file.name, offset: 0, evidence: file.name, kind: 'structure' });
  if (type.id === 'elf') {
    const interpreter = strings.find(item => item.text.includes('/lib') && item.text.includes('ld'));
    if (interpreter) addFinding(findings, { id: 'elf-interpreter', severity: 'info', title: 'Найден динамический загрузчик ELF', explanation: 'Исполняемый ELF-файл использует динамический загрузчик. Это стандартно для многих программ Linux.', source: file.name, offset: interpreter.offset, evidence: interpreter.text, kind: 'structure' });
  }
  onProgress({ stage: 'report', progress: 88, detail: 'Формирование отчёта' });
  const score = Math.min(100, severityScore(findings));
  const high = findings.filter(item => item.severity === 'high').length;
  const medium = findings.filter(item => item.severity === 'medium').length;
  // Red/high is intentionally reserved for a future confirmed signature or trusted reputation verdict.
  const verdict = high ? 'attention' : medium ? 'review' : 'no-obvious';
  const limitations = [];
  if (file.size > MAX_STRING_SCAN_BYTES) limitations.push('Строковые индикаторы проверялись только в первых ' + (MAX_STRING_SCAN_BYTES / 1024 / 1024) + ' МБ файла.');
  if (type.id === 'zip' && file.size > MAX_ARCHIVE_BUFFER_BYTES) limitations.push('ZIP-архив превышает 500 МБ: проверены потоковый SHA-256 и первые 8 МБ; полный разбор контейнера не выполнялся.');
  else if (type.id === 'zip' && (!archive || !archive.valid)) limitations.push('Не удалось корректно прочитать ZIP-каталог.');
  if (archive?.truncated) limitations.push(archive.note);
  if (archive?.note && !archive.truncated) limitations.push(archive.note);
  if (archiveBudgetLimited) limitations.push('Глубокая проверка архива ограничена защитным бюджетом: до 3 уровней вложенности, 5000 элементов и 128 МБ распакованных данных; отдельный элемент более 16 МБ пропускается.');
  if (type.id === 'rar' || type.id === '7z' || type.id === 'gzip') limitations.push('Внутреннее содержимое этого формата пока не распаковывается локальным анализатором.');
  if (type.id === 'pe' && pe?.valid) limitations.push('PE-анализ пока ограничен заголовками, секциями и первичным списком импортов в доступной области первых 8 МБ; дизассемблирование не выполняется.');
  if (archive?.apkLike) limitations.push('DEX-код пока не декомпилируется; проверены структура контейнера, строки и доступные признаки манифеста.');
  if (type.id === 'pdf') limitations.push('PDF-проверка основана на сигнатурах объектов и строках, без полного разбора графа объектов и JavaScript.');
  limitations.push('Эвристические совпадения не считаются подтверждённым заражением. Красный/высокий уровень зарезервирован для подтверждённой сигнатуры или надёжной репутационной базы; такие источники пока не подключены.');
  limitations.push('Не выполнялись запуск файла, сверка с коммерческими антивирусными базами и поведенческая песочница; отдельный облачный этап AUREX выполняется только при его включении.');
  onProgress({ stage: 'complete', progress: 100, detail: 'Локальный анализ завершён' });

  return {
    id: crypto.randomUUID ? crypto.randomUUID() : sha256.slice(0, 16) + '-' + Date.now(),
    name: file.name,
    size: file.size,
    mime: file.type || 'не указан',
    sha256,
    type,
    analyzedAt: new Date().toISOString(),
    verdict,
    score,
    counts: { high, medium, low: findings.filter(item => item.severity === 'low').length, info: findings.filter(item => item.severity === 'info').length },
    findings: findings.sort((a, b) => ({ high: 0, medium: 1, low: 2, info: 3 }[a.severity] - ({ high: 0, medium: 1, low: 2, info: 3 }[b.severity]))),
    archive: archive ? { valid: archive.valid, total: archive.total || 0, entries: archive.entries.slice(0, 80).map(entry => ({ name: entry.name, size: entry.uncompressedSize, compressed: entry.compressedSize, encrypted: entry.encrypted })), apkLike: archive.apkLike, officeMacros: archive.officeMacros, truncated: archive.truncated } : null,
    pe: pe ? { valid: pe.valid, sectionCount: pe.sectionCount || 0, sections: pe.sections, imports: pe.imports } : null,
    limitations,
    analysisMode: 'local-static-v1'
  };
}

export function formatBytes(value) {
  if (!Number.isFinite(value) || value < 0) return '—';
  if (value < 1024) return value + ' Б';
  if (value < 1024 * 1024) return (value / 1024).toFixed(1) + ' КБ';
  if (value < 1024 * 1024 * 1024) return (value / (1024 * 1024)).toFixed(2) + ' МБ';
  return (value / (1024 * 1024 * 1024)).toFixed(2) + ' ГБ';
}

export function escapeHtml(value) {
  return String(value ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}
