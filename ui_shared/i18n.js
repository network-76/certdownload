/*
 * 中文模块说明：共享前端国际化管理器（支持 zh/en 切换、localStorage 持久化与参数插值）。
 */
(function (global) {
  "use strict";

  var STORAGE_KEY = "cis_ui_lang";
  var dicts = {
    zh: global.CisI18nZh || {},
    en: global.CisI18nEn || {}
  };

  /* 读取已持久化的界面语言（默认中文） */
  function loadInitialLang() {
    try {
      var saved = global.localStorage && global.localStorage.getItem(STORAGE_KEY);
      if (saved === "en" || saved === "zh") return saved;
    } catch (_) {}
    return "zh";
  }

  var currentLang = loadInitialLang();

  /* 同步 HTML lang 属性与标题 */
  function syncDocumentMeta() {
    try {
      document.documentElement.lang = currentLang === "en" ? "en" : "zh-CN";
      document.title = t("app.title");
    } catch (_) {}
  }

  /* 获取当前语言代码（"zh" 或 "en"） */
  function getLang() {
    return currentLang;
  }

  /* 切换并持久化界面语言 */
  function setLang(lang) {
    currentLang = lang === "en" ? "en" : "zh";
    try {
      if (global.localStorage) global.localStorage.setItem(STORAGE_KEY, currentLang);
    } catch (_) {}
    syncDocumentMeta();
  }

  /* 读取文案并执行 {key} 占位符插值 */
  function t(key, vars) {
    var d = dicts[currentLang] || dicts.zh;
    var s = Object.prototype.hasOwnProperty.call(d, key)
      ? d[key]
      : (Object.prototype.hasOwnProperty.call(dicts.zh, key) ? dicts.zh[key] : key);
    if (!vars) return s;
    return String(s).replace(/\{(\w+)\}/g, function (_, k) {
      return Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : "";
    });
  }

  syncDocumentMeta();

  global.CisI18n = {
    getLang: getLang,
    setLang: setLang,
    t: t
  };
})(window);

