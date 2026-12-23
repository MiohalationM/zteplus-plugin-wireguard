(function () {
  'use strict';

  var sdk = window.ZTEPlusSDK;
  var state = {
    status: null,
    peers: [],
    editingPeerId: '',
    routeMode: 'lan',
    confirmDeleteId: '',
    activeQR: null,
    pollTimer: 0
  };

  function el(id) {
    return document.getElementById(id);
  }

  function make(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function syncHeight() {
    if (sdk && typeof sdk.syncHeight === 'function') sdk.syncHeight();
  }

  function api(path, opts) {
    var rel = String(path || '').replace(/^\/+/, '');
    if (sdk && typeof sdk.api === 'function') {
      return sdk.api(rel, opts);
    }
    return fetch(rel, Object.assign({ credentials: 'same-origin' }, opts)).then(function (res) {
      var isJSON = (res.headers.get('content-type') || '').indexOf('json') >= 0;
      return (isJSON ? res.json() : res.text()).then(function (body) {
        if (!res.ok) throw new Error((body && (body.error || body.message)) || ('HTTP ' + res.status));
        return body;
      });
    });
  }

  function apiJSON(method, path, payload) {
    return api(path, {
      method: method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {})
    });
  }

  var noticeTimer = 0;
  function showNotice(msg, tone) {
    var box = el('notice');
    box.className = 'hint' + (tone ? ' ' + tone : '');
    box.textContent = msg;
    box.hidden = false;
    if (noticeTimer) window.clearTimeout(noticeTimer);
    noticeTimer = window.setTimeout(function () {
      box.hidden = true;
      syncHeight();
    }, 4500);
    syncHeight();
  }

  function formatBytes(n) {
    var v = Number(n) || 0;
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KiB';
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(1) + ' MiB';
    return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GiB';
  }

  function formatRelativeTime(unixSec) {
    var ts = Number(unixSec) || 0;
    if (ts <= 0) return '尚未握手';
    var diff = Math.floor(Date.now() / 1000) - ts;
    if (diff < 10) return '刚刚';
    if (diff < 60) return diff + ' 秒前';
    if (diff < 3600) return Math.floor(diff / 60) + ' 分钟前';
    if (diff < 86400) return Math.floor(diff / 3600) + ' 小时前';
    return Math.floor(diff / 86400) + ' 天前';
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function renderDetectedPills(container, st, onPick) {
    clearChildren(container);
    var items = [];
    if (st && st.detected_ipv6) items.push({ label: 'IPv6: ' + st.detected_ipv6, val: st.detected_ipv6 });
    if (st && st.detected_ipv4) items.push({ label: 'IPv4: ' + st.detected_ipv4, val: st.detected_ipv4 });
    if (items.length === 0) {
      container.appendChild(make('span', 'muted', '未在本地网卡检测到公网 IP，请填写 DDNS 域名或运营商公网地址。'));
      return;
    }
    container.appendChild(make('span', 'muted', '检测到地址（点击填入）：'));
    items.forEach(function (it) {
      var btn = make('button', 'wg-pill mono', it.label);
      btn.type = 'button';
      btn.addEventListener('click', function () {
        onPick(it.val);
      });
      container.appendChild(btn);
    });
  }

  function renderStatus() {
    var st = state.status;
    if (!st) return;

    var badge = el('srv-badge');
    if (!st.enabled) {
      badge.className = 'badge muted';
      badge.textContent = '已暂停';
    } else if (st.tun_up) {
      badge.className = 'badge green';
      badge.textContent = '运行中';
    } else {
      badge.className = 'badge amber';
      badge.textContent = '待就绪';
    }

    el('srv-enabled').checked = !!st.enabled;
    el('srv-enabled-label').textContent = st.enabled ? '已启用' : '已暂停';
    el('ov-port').textContent = 'UDP ' + st.listen_port;
    el('ov-iface').textContent = (st.interface || 'wg0') + ' · ' + (st.tunnel_cidr || '');
    el('ov-peers').textContent = st.online_peers + ' / ' + st.peer_count;
    el('ov-traffic').textContent = formatBytes((st.total_rx_bytes || 0) + (st.total_tx_bytes || 0));
    el('ov-traffic-detail').textContent = '↓ ' + formatBytes(st.total_rx_bytes || 0) + ' · ↑ ' + formatBytes(st.total_tx_bytes || 0);
    el('ov-endpoint').textContent = st.endpoint_host || '未设置';
    el('ov-lan').textContent = '内网 ' + (st.lan_cidr || '-');

    var tip = el('endpoint-tip');
    if (!st.endpoint_host && (st.detected_ipv6 || st.detected_ipv4)) {
      el('endpoint-tip-text').textContent = '尚未填写公网入口地址，可一键采用路由器检测到的地址：';
      renderDetectedPills(el('endpoint-tip-pills'), st, function (val) {
        apiJSON('PUT', 'api/server', { endpoint_host: val }).then(function (updated) {
          state.status = updated;
          renderStatus();
          fillSettingsForm();
          showNotice('已将公网访问地址设为 ' + val, 'blue');
        }).catch(function (err) {
          showNotice('保存公网地址失败：' + err.message, 'red');
        });
      });
      tip.hidden = false;
    } else {
      tip.hidden = true;
    }

    var errHint = el('last-error-hint');
    if (st.last_error) {
      errHint.textContent = st.last_error;
      errHint.hidden = false;
    } else {
      errHint.hidden = true;
    }

    el('s-pubkey').textContent = st.server_public_key || '-';
    renderDetectedPills(el('detected-pills'), st, function (val) {
      el('s-endpoint').value = val;
      el('s-endpoint').focus();
    });
  }

  function fillSettingsForm() {
    var st = state.status;
    if (!st) return;
    el('s-endpoint').value = st.endpoint_host || '';
    el('s-port').value = st.listen_port || 51820;
    el('s-tunnel-cidr').value = st.tunnel_cidr || '10.66.66.1/24';
    el('s-dns').value = st.dns_server || '';
    el('s-mtu').value = st.mtu || 1380;
    el('s-pubkey').textContent = st.server_public_key || '-';
  }

  function setRouteMode(mode) {
    state.routeMode = mode === 'all' ? 'all' : 'lan';
    var buttons = el('route-mode-pills').querySelectorAll('button');
    buttons.forEach(function (btn) {
      btn.setAttribute('aria-pressed', btn.dataset.mode === state.routeMode ? 'true' : 'false');
    });
    el('route-mode-desc').textContent = state.routeMode === 'all'
      ? '全隧道仅转发 IPv4 流量，IPv6 仍通过设备本地网络直连。'
      : '仅将家庭局域网与隧道网段流量送回路由器，其他公网访问保持本地直连，省电且更稳定。';
  }

  function openPeerForm(peer) {
    state.editingPeerId = peer ? peer.id : '';
    el('peer-form-error').hidden = true;
    el('peer-form-title').textContent = peer ? ('编辑设备：' + peer.name) : '添加设备';
    el('p-name').value = peer ? peer.name : '';
    el('p-address').value = peer ? peer.address : '';
    el('p-enabled').checked = peer ? !!peer.enabled : true;
    el('p-psk-wrap').hidden = !!peer;
    el('p-psk').checked = true;
    setRouteMode(peer ? peer.route_mode : 'lan');
    el('settings-card').hidden = true;
    el('peer-form-card').hidden = false;
    el('p-name').focus();
    syncHeight();
  }

  function closePeerForm() {
    el('peer-form-card').hidden = true;
    state.editingPeerId = '';
    syncHeight();
  }

  function openSettings() {
    fillSettingsForm();
    el('settings-error').hidden = true;
    el('rotate-confirm').hidden = true;
    el('peer-form-card').hidden = true;
    el('settings-card').hidden = false;
    syncHeight();
  }

  function closeSettings() {
    el('settings-card').hidden = true;
    el('rotate-confirm').hidden = true;
    syncHeight();
  }

  function openQR(peerId) {
    api('api/peers/' + encodeURIComponent(peerId) + '/config').then(function (data) {
      state.activeQR = data;
      el('qr-title').textContent = '扫码连接 · ' + data.name;
      el('qr-img').src = data.qr_data_uri;
      el('qr-filename').textContent = data.filename || 'wg-peer.conf';
      el('qr-conf-text').textContent = data.conf || '';
      el('qr-endpoint-warn').hidden = !data.endpoint_missing;
      el('qr-card').hidden = false;
      el('qr-card').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      syncHeight();
    }).catch(function (err) {
      showNotice('读取配置失败：' + err.message, 'red');
    });
  }

  function closeQR() {
    el('qr-card').hidden = true;
    el('qr-conf-text').textContent = '';
    el('qr-img').removeAttribute('src');
    state.activeQR = null;
    syncHeight();
  }

  function renderPeers() {
    var list = el('peer-list');
    clearChildren(list);
    el('peer-count-hint').textContent = '共 ' + state.peers.length + ' 台';

    if (state.peers.length === 0) {
      var emptyCard = make('div', 'card empty wg-empty-card');
      emptyCard.appendChild(make('p', '', '还没有添加客户端设备。'));
      var cta = make('button', 'btn primary', '+ 添加第一台设备');
      cta.type = 'button';
      cta.addEventListener('click', function () {
        openPeerForm(null);
      });
      emptyCard.appendChild(cta);
      list.appendChild(emptyCard);
      syncHeight();
      return;
    }

    state.peers.forEach(function (peer) {
      var card = make('article', 'card wg-peer-card' + (peer.enabled ? '' : ' is-disabled'));

      var top = make('div', 'wg-peer-top');
      var nameWrap = make('div', 'wg-peer-name-wrap');
      nameWrap.appendChild(make('span', 'wg-dot' + (peer.online ? ' is-online' : '')));
      nameWrap.appendChild(make('span', 'wg-peer-name', peer.name));
      top.appendChild(nameWrap);

      var toggle = document.createElement('input');
      toggle.type = 'checkbox';
      toggle.className = 'toggle';
      toggle.checked = !!peer.enabled;
      toggle.setAttribute('aria-label', '启用设备 ' + peer.name);
      toggle.addEventListener('change', function () {
        toggle.disabled = true;
        apiJSON('PUT', 'api/peers/' + encodeURIComponent(peer.id), { enabled: toggle.checked })
          .then(function () {
            return refreshAll();
          })
          .catch(function (err) {
            toggle.checked = !toggle.checked;
            showNotice('切换设备状态失败：' + err.message, 'red');
          })
          .finally(function () {
            toggle.disabled = false;
          });
      });
      top.appendChild(toggle);
      card.appendChild(top);

      var badges = make('div', 'wg-badges');
      if (!peer.enabled) {
        badges.appendChild(make('span', 'badge muted', '已停用'));
      } else if (peer.online) {
        badges.appendChild(make('span', 'badge green', '在线'));
      } else {
        badges.appendChild(make('span', 'badge muted', '离线'));
      }
      badges.appendChild(make(
        'span',
        peer.route_mode === 'all' ? 'badge violet' : 'badge blue',
        peer.route_mode === 'all' ? '全局回家（仅 IPv4）' : '仅回家内网'
      ));
      if (peer.has_preshared_key) {
        badges.appendChild(make('span', 'badge teal', 'PSK'));
      }
      card.appendChild(badges);

      var box = make('div', 'wg-peer-box');
      box.appendChild(make('div', 'wg-peer-ip mono', peer.address));
      var meta1 = make('div', 'wg-peer-meta');
      meta1.appendChild(make('span', '', '最近握手：' + formatRelativeTime(peer.last_handshake_unix)));
      meta1.appendChild(make('span', 'mono', '↓ ' + formatBytes(peer.rx_bytes) + ' · ↑ ' + formatBytes(peer.tx_bytes)));
      box.appendChild(meta1);
      if (peer.endpoint) {
        var meta2 = make('div', 'wg-peer-meta');
        meta2.appendChild(make('span', 'mono', '来源：' + peer.endpoint));
        box.appendChild(meta2);
      }
      card.appendChild(box);

      if (state.confirmDeleteId === peer.id) {
        var confirmBar = make('div', 'wg-confirm-bar');
        confirmBar.appendChild(make('span', '', '确定删除「' + peer.name + '」？'));
        var btns = make('div', 'row');
        var cancelBtn = make('button', 'btn wg-btn-sm', '取消');
        cancelBtn.type = 'button';
        cancelBtn.addEventListener('click', function () {
          state.confirmDeleteId = '';
          renderPeers();
        });
        var okBtn = make('button', 'btn danger wg-btn-sm', '确认删除');
        okBtn.type = 'button';
        okBtn.addEventListener('click', function () {
          api('api/peers/' + encodeURIComponent(peer.id), { method: 'DELETE' }).then(function () {
            state.confirmDeleteId = '';
            if (state.activeQR && state.activeQR.id === peer.id) closeQR();
            showNotice('已删除设备「' + peer.name + '」');
            return refreshAll();
          }).catch(function (err) {
            showNotice('删除失败：' + err.message, 'red');
          });
        });
        btns.appendChild(cancelBtn);
        btns.appendChild(okBtn);
        confirmBar.appendChild(btns);
        card.appendChild(confirmBar);
      } else {
        var actions = make('div', 'wg-peer-actions');
        var qrBtn = make('button', 'btn primary', '扫码 / 配置');
        qrBtn.type = 'button';
        qrBtn.addEventListener('click', function () {
          openQR(peer.id);
        });
        var editBtn = make('button', 'btn', '编辑');
        editBtn.type = 'button';
        editBtn.addEventListener('click', function () {
          openPeerForm(peer);
        });
        var delBtn = make('button', 'btn ghost', '删除');
        delBtn.type = 'button';
        delBtn.addEventListener('click', function () {
          state.confirmDeleteId = peer.id;
          renderPeers();
        });
        actions.appendChild(qrBtn);
        actions.appendChild(editBtn);
        actions.appendChild(delBtn);
        card.appendChild(actions);
      }

      list.appendChild(card);
    });
    syncHeight();
  }

  function refreshAll() {
    return Promise.all([
      api('api/status'),
      api('api/peers')
    ]).then(function (results) {
      state.status = results[0];
      state.peers = (results[1] && Array.isArray(results[1].peers)) ? results[1].peers : [];
      renderStatus();
      renderPeers();
    }).catch(function (err) {
      var badge = el('srv-badge');
      badge.className = 'badge red';
      badge.textContent = '未连接';
      showNotice('读取 WireGuard 状态失败：' + err.message, 'red');
    });
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        var ok = document.execCommand('copy');
        document.body.removeChild(ta);
        ok ? resolve() : reject(new Error('复制失败'));
      } catch (err) {
        reject(err);
      }
    });
  }

  // Event bindings
  el('srv-enabled').addEventListener('change', function () {
    var toggle = el('srv-enabled');
    var want = toggle.checked;
    toggle.disabled = true;
    apiJSON('PUT', 'api/server', { enabled: want }).then(function (updated) {
      state.status = updated;
      renderStatus();
      showNotice(want ? 'WireGuard 服务已启用' : 'WireGuard 服务已暂停');
      return refreshAll();
    }).catch(function (err) {
      toggle.checked = !want;
      showNotice('切换服务状态失败：' + err.message, 'red');
    }).finally(function () {
      toggle.disabled = false;
    });
  });

  el('btn-toggle-settings').addEventListener('click', function () {
    if (el('settings-card').hidden) {
      openSettings();
    } else {
      closeSettings();
    }
  });
  el('btn-close-settings').addEventListener('click', closeSettings);
  el('btn-cancel-settings').addEventListener('click', closeSettings);
  el('btn-open-add').addEventListener('click', function () {
    openPeerForm(null);
  });
  el('btn-close-peer-form').addEventListener('click', closePeerForm);
  el('btn-cancel-peer-form').addEventListener('click', closePeerForm);
  el('btn-close-qr').addEventListener('click', closeQR);
  el('btn-qr-goto-settings').addEventListener('click', function () {
    openSettings();
    el('s-endpoint').focus();
  });
  el('btn-refresh').addEventListener('click', function () {
    refreshAll();
  });

  el('route-mode-pills').querySelectorAll('button').forEach(function (btn) {
    btn.addEventListener('click', function () {
      setRouteMode(btn.dataset.mode);
    });
  });

  el('btn-copy-conf').addEventListener('click', function () {
    if (!state.activeQR) return;
    copyText(state.activeQR.conf).then(function () {
      showNotice('已复制配置文件到剪贴板');
    }).catch(function () {
      showNotice('当前浏览器限制自动复制，请长按配置文本或点击下载 .conf', 'amber');
    });
  });

  el('btn-download-conf').addEventListener('click', function () {
    if (!state.activeQR) return;
    var blob = new Blob([state.activeQR.conf], { type: 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = state.activeQR.filename || 'wg-peer.conf';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  });

  el('btn-rotate-ask').addEventListener('click', function () {
    el('rotate-confirm').hidden = false;
    syncHeight();
  });
  el('btn-rotate-cancel').addEventListener('click', function () {
    el('rotate-confirm').hidden = true;
    syncHeight();
  });
  el('btn-rotate-confirm').addEventListener('click', function () {
    api('api/server/rotate-key', { method: 'POST' }).then(function (updated) {
      state.status = updated;
      el('rotate-confirm').hidden = true;
      renderStatus();
      closeQR();
      showNotice('服务端密钥已轮换，请为已有设备重新扫码导入配置', 'amber');
    }).catch(function (err) {
      showNotice('轮换密钥失败：' + err.message, 'red');
    });
  });

  el('settings-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var errBox = el('settings-error');
    errBox.hidden = true;
    var port = parseInt(el('s-port').value, 10);
    var mtu = parseInt(el('s-mtu').value, 10);
    if (!port || port < 1024 || port > 65535) {
      errBox.textContent = 'UDP 监听端口必须在 1024–65535 之间';
      errBox.hidden = false;
      syncHeight();
      return;
    }
    if (!mtu || mtu < 1280 || mtu > 1500) {
      errBox.textContent = 'MTU 必须在 1280–1500 之间';
      errBox.hidden = false;
      syncHeight();
      return;
    }
    var payload = {
      endpoint_host: el('s-endpoint').value.trim(),
      listen_port: port,
      tunnel_cidr: el('s-tunnel-cidr').value.trim(),
      dns_server: el('s-dns').value.trim(),
      mtu: mtu
    };
    apiJSON('PUT', 'api/server', payload).then(function (updated) {
      state.status = updated;
      renderStatus();
      closeSettings();
      if (state.activeQR) openQR(state.activeQR.id);
      showNotice('服务端设置已保存');
    }).catch(function (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
      syncHeight();
    });
  });

  el('peer-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var errBox = el('peer-form-error');
    errBox.hidden = true;
    var name = el('p-name').value.trim();
    if (!name) {
      errBox.textContent = '请填写设备名称';
      errBox.hidden = false;
      syncHeight();
      return;
    }
    var addr = el('p-address').value.trim();
    var enabled = el('p-enabled').checked;

    if (state.editingPeerId) {
      var patch = { name: name, route_mode: state.routeMode, enabled: enabled };
      if (addr) patch.address = addr;
      apiJSON('PUT', 'api/peers/' + encodeURIComponent(state.editingPeerId), patch)
        .then(function () {
          closePeerForm();
          showNotice('设备已更新');
          return refreshAll();
        })
        .catch(function (err) {
          errBox.textContent = err.message;
          errBox.hidden = false;
          syncHeight();
        });
      return;
    }

    var createReq = {
      name: name,
      route_mode: state.routeMode,
      enabled: enabled,
      use_psk: el('p-psk').checked
    };
    if (addr) createReq.address = addr;
    apiJSON('POST', 'api/peers', createReq)
      .then(function (created) {
        closePeerForm();
        showNotice('已添加设备「' + created.name + '」，请扫码导入');
        return refreshAll().then(function () {
          openQR(created.id);
        });
      })
      .catch(function (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
        syncHeight();
      });
  });

  function startPolling() {
    if (state.pollTimer) window.clearInterval(state.pollTimer);
    state.pollTimer = window.setInterval(function () {
      if (document.visibilityState === 'visible') {
        refreshAll();
      }
    }, 5000);
  }

  refreshAll();
  startPolling();
})();
