(function () {
  'use strict';
  document.documentElement.classList.add('js');

  var menu = document.getElementById('menu');
  var nav = document.getElementById('nav');
  function toggle(open) {
    nav.classList.toggle('open', open);
    menu.setAttribute('aria-expanded', String(open));
  }
  menu.addEventListener('click', function () { toggle(!nav.classList.contains('open')); });
  nav.addEventListener('click', function (e) { if (e.target.closest('a')) toggle(false); });

  // Click, or the arrow, Home and End keys, select a tab.
  function tabs(root, show) {
    var list = Array.from(root.querySelectorAll('[role=tab]'));
    function select(tab) {
      list.forEach(function (t) {
        t.setAttribute('aria-selected', String(t === tab));
        t.tabIndex = t === tab ? 0 : -1;
      });
      show(tab, list);
    }
    list.forEach(function (tab, i) {
      tab.addEventListener('click', function () { select(tab); });
      tab.addEventListener('keydown', function (e) {
        var n = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: list.length - 1 }[e.key];
        if (n === undefined) return;
        e.preventDefault();
        var next = list[(n + list.length) % list.length];
        next.focus();
        select(next);
      });
    });
    select(list[0]);
  }

  // Real messages, sealed with throwaway keys. ECB and CBC come from the 1.2.0 DLL,
  // AEAD from an implementation checked against the vector in the specification.
  var NICKS = ['alice', 'bob', 'alice'];
  var TEXT = ['see you at nine', 'see you at nine', 'bring the maps'];
  var MODES = {
    aead: {
      wire: ['+FISH-AEAD1 dWYhUNDOBtCNu3Xlu9nzBwAAayqrJQAAAAAAAAAAOp0jsSnOmju9WHJAw9-F41CheAlt6CtrQPvwQUyQIg',
        '+FISH-AEAD1 ADKjISgzqP3pd5UGZ0UlBwAAayqrKQAAAAAAAAAA6xJkSO9eE_lVFbIqndWkojnMMUA_O_ew1dR0ME4A_A',
        '+FISH-AEAD1 dWYhUNDOBtCNu3Xlu9nzBwAAayqrLgAAAAAAAAABAIm97BcNNbqqFwTjf4qVaX52nx4a9AUByrvRvY9i'],
      note: 'Changed, replayed or forged messages are not accepted. The [AEAD] mark shows that a message passed the check.'
    },
    cbc: {
      wire: ['+OK *TmqikhgD2+KEmPNBxzCfoijrLWJcr3YS', '+OK *mtMF6abU2iTh11W+zn1n3k7ZnizVfdvd', '+OK *DGAeCO35cOOfjbIMnddBLrUuuq23PoxH'],
      note: 'The same text looks different each time. Mircryption and many FiSH clients can read it, but nothing proves that a message was not changed or replayed.'
    },
    ecb: {
      wire: ['+OK JnUff1Aegpp.0V9ay0PRRQb/', '+OK JnUff1Aegpp.0V9ay0PRRQb/', '+OK 3kA.p.zZAK01yN7.F0jgLv.0'],
      repeat: true,
      note: 'Any FiSH client can read it. But the same text always gives the same result, so an observer can tell that Bob repeated Alice. Use it only when a contact has nothing better.'
    }
  };
  function el(name, text) {
    var e = document.createElement(name);
    e.textContent = text;
    return e;
  }
  var clear = document.getElementById('clear');
  var wire = document.getElementById('wire');
  tabs(document.getElementById('demo'), function (tab) {
    var mode = MODES[tab.dataset.mode];
    clear.textContent = wire.textContent = '';
    NICKS.forEach(function (nick, i) {
      var end = i < NICKS.length - 1 ? '\n' : '';
      clear.append(el('b', '<' + nick + '>'), ' ');
      if (mode === MODES.aead) clear.append(el('i', '[AEAD]'), ' ');
      clear.append(TEXT[i] + end);
      wire.append(el('b', '<' + nick + '>'), ' ', mode.repeat && i < 2 ? el('mark', mode.wire[i]) : mode.wire[i], end);
    });
    document.getElementById('note').textContent = mode.note;
    document.getElementById('demo-body').setAttribute('aria-labelledby', tab.id);
  });

  tabs(document.getElementById('code'), function (tab, list) {
    list.forEach(function (t) {
      document.getElementById(t.getAttribute('aria-controls')).hidden = t !== tab;
    });
  });

  document.querySelectorAll('pre[data-copy]').forEach(function (pre) {
    var text = pre.textContent;
    pre.textContent = '';
    pre.append(el('span', text));
    if (!navigator.clipboard) return;
    var button = el('button', 'Copy');
    button.type = 'button';
    button.className = 'copy';
    button.setAttribute('aria-label', 'Copy ' + text);
    button.addEventListener('click', function () {
      navigator.clipboard.writeText(text).then(function () { button.textContent = 'Copied'; },
        function () { button.textContent = 'Not copied'; })
        .then(function () { setTimeout(function () { button.textContent = 'Copy'; }, 1500); });
    });
    pre.append(button);
  });
})();
