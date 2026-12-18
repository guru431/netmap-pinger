'use strict';

const uiLanguage = document.documentElement.lang === 'en' ? 'en' : 'ru';
const uiLocale = uiLanguage === 'en' ? 'en-GB' : 'ru-RU';

function tr(source, ...values) {
  const message = uiLanguage === 'en' && Object.hasOwn(netmapEnglish, source) ? netmapEnglish[source] : source;
  const localized=message.replace(/МСК|MSK/g,label=>typeof displayZone==='function'&&displayZone()!=='Europe/Moscow'?displayZone():label);
  return values.length ? localized.replace(/\{(\d+)\}/g, (slot, index) => values[index] ?? slot) : localized;
}

function apiMessage(detail) {
  if(typeof detail==='string')return serverMessage(detail);
  if(typeof detail?.message==='string'&&Array.isArray(detail.params))return tr(detail.message,...detail.params);
  return tr("Проверьте адреса и значения полей");
}

function serverMessage(value) {
  const source = String(value ?? '');
  const dns = /^DNS → ([^;]+)(?:; (.*))?$/.exec(source);
  if(dns)return 'DNS → '+dns[1]+(dns[2]?'; '+serverMessage(dns[2]):'');
  // Older history rows stored the denied address in plain text.
  const legacy='Направление запрещено политикой опроса: ';
  if(source.startsWith(legacy))return tr("Направление запрещено политикой опроса: {0}",source.slice(legacy.length));
  return tr(source);
}

// Only translate the fixed labels in the HTML shell. Map data is rendered by app.js.
if (uiLanguage === 'en') {
  for (const node of document.querySelectorAll('[data-i18n]')) node.textContent = tr(node.textContent);
  for (const node of document.querySelectorAll('[data-i18n-attrs]')) {
    for (const attribute of node.dataset.i18nAttrs.split(' ')) {
      node.setAttribute(attribute, tr(node.getAttribute(attribute)));
    }
  }
}
