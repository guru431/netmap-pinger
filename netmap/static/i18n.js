'use strict';

const uiLanguage = document.documentElement.lang === 'en' ? 'en' : 'ru';
const uiLocale = uiLanguage === 'en' ? 'en-GB' : 'ru-RU';

function tr(source, ...values) {
  const message = uiLanguage === 'en' && Object.hasOwn(netmapEnglish, source) ? netmapEnglish[source] : source;
  return values.length ? message.replace(/\{(\d+)\}/g, (slot, index) => values[index] ?? slot) : message;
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
  const policy = /^Направление запрещено политикой опроса: (.+)$/.exec(source);
  if(policy)return tr("Направление запрещено политикой опроса: {0}",policy[1]);
  const duplicate = /^Эти строки адресов обозначают одну цель: (.+)$/.exec(source);
  if(duplicate)return tr("Эти строки адресов обозначают одну цель: {0}",duplicate[1]);
  const limit = /^Остановлено по лимиту (\d+) с$/.exec(source);
  return limit ? tr("Остановлено по лимиту {0} с", limit[1]) : tr(source);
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
