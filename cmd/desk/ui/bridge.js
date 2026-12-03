// 异步绑定垫片：桌面端把每个 goXxx 绑定成 __async_goXxx(调用号, ...参数)，在 Go 的 goroutine 里执行，
// 结果经 window.__aeroResolve 回来；这里把 window.goXxx 还原成返回 Promise 的函数（见 internal/desk/ipc_async.go）。
// 没有 __async_ 绑定时（浏览器预览、测试桩）什么也不做。
(function () {
  var pending = {}, seq = 0, PREFIX = '__async_';
  window.__aeroResolve = function (id, ok, val) {
    var p = pending[id];
    if (!p) return;
    delete pending[id];
    if (ok) p.resolve(val); else p.reject(val);
  };
  Object.getOwnPropertyNames(window).forEach(function (k) {
    if (k.indexOf(PREFIX) !== 0 || typeof window[k] !== 'function') return;
    var raw = window[k];
    window[k.slice(PREFIX.length)] = function () {
      var args = Array.prototype.slice.call(arguments);
      return new Promise(function (resolve, reject) {
        var id = String(++seq);
        pending[id] = { resolve: resolve, reject: reject };
        try {
          var r = raw.apply(window, [id].concat(args));
          if (r && typeof r.catch === 'function') {
            r.catch(function (e) { if (pending[id]) { delete pending[id]; reject(e); } });
          }
        } catch (e) { delete pending[id]; reject(e); }
      });
    };
  });
})();
