// przed wczytaniem aplikacji, żeby nie mignął zły motyw
try { var t = localStorage.getItem('theme'); if (t) document.documentElement.dataset.theme = t; } catch (e) {}
