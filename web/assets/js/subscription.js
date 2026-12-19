(function () {
  // Vue app for Subscription page
  const el = document.getElementById('subscription-data');
  if (!el) return;
  const textarea = document.getElementById('subscription-links');
  const rawLinks = (textarea?.value || '').split('\n').filter(Boolean);

  const data = {
    sId: el.getAttribute('data-sid') || '',
    subUrl: el.getAttribute('data-sub-url') || '',
    subJsonUrl: el.getAttribute('data-subjson-url') || '',
    subClashUrl: el.getAttribute('data-subclash-url') || '',
    download: el.getAttribute('data-download') || '',
    upload: el.getAttribute('data-upload') || '',
    used: el.getAttribute('data-used') || '',
    total: el.getAttribute('data-total') || '',
    remained: el.getAttribute('data-remained') || '',
    expireMs: (parseInt(el.getAttribute('data-expire') || '0', 10) || 0) * 1000,
    lastOnlineMs: (parseInt(el.getAttribute('data-lastonline') || '0', 10) || 0),
    downloadByte: parseInt(el.getAttribute('data-downloadbyte') || '0', 10) || 0,
    uploadByte: parseInt(el.getAttribute('data-uploadbyte') || '0', 10) || 0,
    totalByte: parseInt(el.getAttribute('data-totalbyte') || '0', 10) || 0,
    datepicker: el.getAttribute('data-datepicker') || 'gregorian',
    subTitle: el.getAttribute('data-subtitle') || '',
    subSupportUrl: el.getAttribute('data-support-url') || '',
    subAnnounce: el.getAttribute('data-announce') || '',
  };

  const uiMsgs = {
    copied: el.getAttribute('data-msg-copied') || 'Copied',
    copyFail: el.getAttribute('data-msg-copy-fail') || 'Copy failed',
    days: el.getAttribute('data-msg-days') || 'days',
    hours: el.getAttribute('data-msg-hours') || 'hours',
    expired: el.getAttribute('data-msg-expired') || 'Expired',
    noExpiry: el.getAttribute('data-msg-no-expiry') || 'No expiry',
  };

  // Normalize lastOnline to milliseconds if it looks like seconds
  if (data.lastOnlineMs && data.lastOnlineMs < 10_000_000_000) {
    data.lastOnlineMs *= 1000;
  }

  function renderLink(item) {
    return (
      Vue.h('a-list-item', {}, [
        Vue.h('a-space', { props: { size: 'small' } }, [
          Vue.h('a-button', { props: { size: 'small' }, on: { click: () => copy(item) } }, [Vue.h('a-icon', { props: { type: 'copy' } })]),
          Vue.h('span', { class: 'break-all' }, item)
        ])
      ])
    );
  }

  function copy(text) {
    if (!text) return;
    ClipboardManager.copyText(text).then(ok => {
      const messageType = ok ? 'success' : 'error';
      Vue.prototype.$message[messageType](ok ? uiMsgs.copied : uiMsgs.copyFail);
    });
  }

  function linkProtocol(link) {
    if (!link) return 'LINK';
    const sep = link.indexOf('://');
    if (sep === -1) return 'LINK';
    const scheme = link.substring(0, sep).toLowerCase();
    if (scheme === 'ss' || scheme === 'ssr') return 'SS';
    if (scheme === 'tg') return 'MTPROTO';
    if (scheme === 'wireguard') return 'WG';
    if (scheme === 'hy2' || scheme === 'hysteria2') return 'HY2';
    return scheme.toUpperCase();
  }

  function open(url) {
    window.location.href = url;
  }

  function drawQR(value) {
    try {
      new QRious({ element: document.getElementById('qrcode'), value, size: 220 });
    } catch (e) {
      console.warn(e);
    }
  }

  // Try to extract a human label (email/ps) from different link types
  function linkName(link, idx) {
    try {
      if (link.startsWith('vmess://')) {
        const json = JSON.parse(atob(link.replace('vmess://', '')));
        if (json.ps) return json.ps;
        if (json.add && json.id) return json.add; // fallback host
      } else if (link.startsWith('vless://') || link.startsWith('trojan://')) {
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
        const qIdx = link.indexOf('?');
        if (qIdx !== -1) {
          const qs = new URL('http://x/?' + link.substring(qIdx + 1, hashIdx !== -1 ? hashIdx : undefined)).searchParams;
          if (qs.get('remark')) return qs.get('remark');
          if (qs.get('email')) return qs.get('email');
        }
        const at = link.indexOf('@');
        const protSep = link.indexOf('://');
        if (at !== -1 && protSep !== -1) return link.substring(protSep + 3, at);
      } else if (link.startsWith('ss://')) {
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
      } else if (link.startsWith('tg://')) {
        // tg://proxy?server=HOST&port=..&secret=.. -> label with the server host.
        const qs = new URL('http://x/?' + link.substring(link.indexOf('?') + 1)).searchParams;
        const host = qs.get('server');
        return host ? 'MTProto (' + host + ')' : 'MTProto';
      } else if (link.startsWith('ssh://')) {
        // ssh://base64(user:pass@host:port)[#label] -> prefer the #label, else the host.
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
        const decoded = atob(link.substring('ssh://'.length));
        const at = decoded.lastIndexOf('@');
        return 'SSH' + (at !== -1 ? ' (' + decoded.substring(at + 1) + ')' : '');
      } else if (link.startsWith('wireguard://')) {
        // wg-c/awg: wireguard://<privkey>@host:port?..#remark -> the remark names the
        // device; fall back to the endpoint so a link without one still reads.
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
        const at = link.indexOf('@');
        const qIdx = link.indexOf('?');
        return at !== -1 ? 'WireGuard (' + link.substring(at + 1, qIdx === -1 ? undefined : qIdx) + ')'
                         : 'WireGuard';
      }
    } catch (e) { /* ignore and fallback */ }
    return 'Link ' + (idx + 1);
  }

  let initialVpnCards = [];
  const rawVpnCardsAttr = el.getAttribute('data-vpncards') || '';
  if (rawVpnCardsAttr.trim()) {
    try {
      let parsed = JSON.parse(rawVpnCardsAttr);
      if (typeof parsed === 'string' && parsed.trim()) {
        parsed = JSON.parse(parsed);
      }
      if (Array.isArray(parsed)) {
        initialVpnCards = parsed;
      }
    } catch (e) { initialVpnCards = []; }
  }

  let initialSmartDns = null;
  const rawSmartDnsAttr = el.getAttribute('data-smartdns') || '';
  const smartDnsEl = document.getElementById('smartdns-data');
  const rawSmartDns = rawSmartDnsAttr.trim() || (smartDnsEl && smartDnsEl.textContent ? smartDnsEl.textContent.trim() : '');
  if (rawSmartDns) {
    try {
      let parsed = JSON.parse(rawSmartDns);
      if (typeof parsed === 'string' && parsed.trim()) {
        parsed = JSON.parse(parsed);
      }
      if (parsed && typeof parsed === 'object') {
        initialSmartDns = parsed;
      }
    } catch (e) { initialSmartDns = null; }
  }
  const pathBase = (typeof window !== 'undefined' && window.location && window.location.pathname)
    ? window.location.pathname.replace(/\/+$/, '')
    : '';
  const dnsBaseUrl = pathBase || (el.getAttribute('data-dns-base-url') || data.subUrl || '').replace(/\/+$/, '');
  const dnsMsgs = {
    ok: el.getAttribute('data-msg-dns-ok') || 'IP registered successfully',
    removed: el.getAttribute('data-msg-dns-removed') || 'IP removed',
    limit: el.getAttribute('data-msg-dns-limit') || 'IP limit reached',
    err: el.getAttribute('data-msg-dns-err') || 'Operation failed',
  };

  const app = new Vue({
    delimiters: ['[[', ']]'],
    el: '#app',
    data: {
      themeSwitcher,
      app: data,
      links: rawLinks,
      vpnCards: initialVpnCards,
      smartDns: initialSmartDns,
      dnsLoading: false,
      configQrModal: {
        visible: false,
        loading: false,
        label: '',
        content: '',
        error: '',
      },
      lang: '',
      qrTab: 'sub',
      linkSearch: '',
      nowTick: Date.now(),
      viewportWidth: (typeof window !== 'undefined' ? window.innerWidth : 1024),
    },
    async mounted() {
      this.lang = LanguageManager.getLanguage();
      const tpl = document.getElementById('subscription-data');
      const sj = tpl ? tpl.getAttribute('data-subjson-url') : '';
      const sc = tpl ? tpl.getAttribute('data-subclash-url') : '';
      if (sj) this.app.subJsonUrl = sj;
      if (sc) this.app.subClashUrl = sc;
      drawQR(this.app.subUrl);
      try {
        const elJson = document.getElementById('qrcode-subjson');
        if (elJson && this.app.subJsonUrl) {
          new QRious({ element: elJson, value: this.app.subJsonUrl, size: 220 });
        }
        const elClash = document.getElementById('qrcode-subclash');
        if (elClash && this.app.subClashUrl) {
          new QRious({ element: elClash, value: this.app.subClashUrl, size: 220 });
        }
      } catch (e) { /* ignore */ }
      this._onResize = () => { this.viewportWidth = window.innerWidth; };
      window.addEventListener('resize', this._onResize);
      this._tickTimer = setInterval(() => { this.nowTick = Date.now(); }, 60000);
    },
    beforeDestroy() {
      if (this._onResize) window.removeEventListener('resize', this._onResize);
      if (this._tickTimer) clearInterval(this._tickTimer);
    },
    computed: {
      isMobile() {
        return this.viewportWidth < 576;
      },
      isUnlimited() {
        return !this.app.totalByte;
      },
      usedByte() {
        return Math.max(0, (this.app.downloadByte || 0) + (this.app.uploadByte || 0));
      },
      remainedByte() {
        if (!this.app.totalByte) return 0;
        return Math.max(0, this.app.totalByte - this.usedByte);
      },
      usedPercent() {
        if (!this.app.totalByte || this.app.totalByte <= 0) return 0;
        const pct = (this.usedByte / this.app.totalByte) * 100;
        if (pct > 0 && pct < 1) return 1;
        return Math.min(100, Math.max(0, Math.round(pct)));
      },
      remainedPercent() {
        if (this.isUnlimited) return 100;
        return Math.max(0, 100 - this.usedPercent);
      },
      downloadSharePercent() {
        if (!this.usedByte) return 0;
        return Math.round(((this.app.downloadByte || 0) / this.usedByte) * 100);
      },
      uploadSharePercent() {
        if (!this.usedByte) return 0;
        return Math.max(0, 100 - this.downloadSharePercent);
      },
      quotaTone() {
        if (!this.isActive) return 'danger';
        if (this.isUnlimited) return 'unlimited';
        if (this.usedPercent >= 90) return 'danger';
        if (this.usedPercent >= 75) return 'warn';
        return 'ok';
      },
      ringCircumference() {
        return 2 * Math.PI * 52;
      },
      usedDashOffset() {
        const pct = this.isUnlimited ? 100 : this.usedPercent;
        return this.ringCircumference * (1 - pct / 100);
      },
      remainedDashOffset() {
        const pct = this.isUnlimited ? 100 : this.remainedPercent;
        return this.ringCircumference * (1 - pct / 100);
      },
      remainingDaysInfo() {
        if (!this.app.expireMs) {
          return { hasExpiry: false, expired: false, pending: false, days: null, hours: 0, urgent: false, label: uiMsgs.noExpiry };
        }
        if (this.app.expireMs < 0) {
          const durMs = Math.abs(this.app.expireMs);
          const totalHours = Math.floor(durMs / 3600000);
          const days = Math.floor(totalHours / 24);
          const hours = Math.max(1, totalHours % 24);
          const label = days > 0 ? (days + ' ' + uiMsgs.days) : (hours + ' ' + uiMsgs.hours);
          return { hasExpiry: true, expired: false, pending: true, days, hours, urgent: false, label };
        }
        const diff = this.app.expireMs - this.nowTick;
        if (diff <= 0) {
          return { hasExpiry: true, expired: true, pending: false, days: 0, hours: 0, urgent: true, label: uiMsgs.expired };
        }
        const totalHours = Math.floor(diff / 3600000);
        const days = Math.floor(totalHours / 24);
        const hours = Math.max(1, totalHours % 24);
        if (days > 0) {
          return { hasExpiry: true, expired: false, pending: false, days, hours, urgent: days <= 3, label: days + ' ' + uiMsgs.days };
        }
        return { hasExpiry: true, expired: false, pending: false, days: 0, hours, urgent: true, label: hours + ' ' + uiMsgs.hours };
      },
      activeQrUrl() {
        if (this.qrTab === 'json' && this.app.subJsonUrl) return this.app.subJsonUrl;
        if (this.qrTab === 'clash' && this.app.subClashUrl) return this.app.subClashUrl;
        return this.app.subUrl;
      },
      safeSupportUrl() {
        const u = (this.app.subSupportUrl || '').trim();
        if (/^(https?:|tg:|mailto:)/i.test(u)) return u;
        return '';
      },
      filteredLinks() {
        const q = (this.linkSearch || '').trim().toLowerCase();
        return this.links
          .map((link, idx) => ({
            link,
            idx,
            name: linkName(link, idx),
            proto: linkProtocol(link),
          }))
          .filter(item => {
            if (!q) return true;
            return item.name.toLowerCase().includes(q)
              || item.proto.toLowerCase().includes(q)
              || item.link.toLowerCase().includes(q);
          });
      },
      isUnlimited() {
        return !this.app.totalByte;
      },
      isActive() {
        const now = Date.now();
        const expiryOk = this.app.expireMs <= 0 || this.app.expireMs >= now;
        const trafficOk = !this.app.totalByte || (this.app.uploadByte + this.app.downloadByte) <= this.app.totalByte;
        return expiryOk && trafficOk;
      },
      shadowrocketUrl() {
        const rawUrl = this.app.subUrl + '?flag=shadowrocket';
        const base64Url = btoa(rawUrl);
        const remark = encodeURIComponent(this.app.sId || 'Subscription');
        return `shadowrocket://add/sub/${base64Url}?remark=${remark}`;
      },
      v2boxUrl() {
        return `v2box://install-sub?url=${encodeURIComponent(this.app.subUrl)}&name=${encodeURIComponent(this.app.sId)}`;
      },
      streisandUrl() {
        return `streisand://import/${encodeURIComponent(this.app.subUrl)}`;
      },
      v2raytunUrl() {
        return this.app.subUrl;
      },
      npvtunUrl() {
        return this.app.subUrl;
      },
      happUrl() {
        return `happ://add/${this.app.subUrl}`;
      }
    },
    methods: {
      renderLink,
      copy,
      copyAllLinks() {
        if (this.links && this.links.length) {
          this.copy(this.links.join('\n'));
        }
      },
      vpnServerDisplay(card) {
        if (!card || !card.server) return '';
        if (card.port && card.port > 0) {
          return card.server + ':' + card.port;
        }
        return card.server;
      },
      copyVpnCard(card) {
        if (!card) return;
        const lines = [card.label + (card.remark ? (' — ' + card.remark) : '')];
        if (card.server) lines.push('Server: ' + this.vpnServerDisplay(card));
        if (card.username) lines.push('Username: ' + card.username);
        if (card.password) lines.push('Password: ' + card.password);
        if (card.psk) lines.push('PSK: ' + card.psk);
        if (card.secret) lines.push('Secret: ' + card.secret);
        if (card.tgUrl) lines.push('Link: ' + card.tgUrl);
        this.copy(lines.join('\n'));
      },
      async openConfigQr(url, label) {
        if (!url) return;
        this.configQrModal.visible = true;
        this.configQrModal.loading = true;
        this.configQrModal.label = label || 'QR Code';
        this.configQrModal.content = '';
        this.configQrModal.error = '';
        try {
          const resp = await fetch(url, { credentials: 'same-origin' });
          if (!resp.ok) throw new Error('HTTP ' + resp.status);
          const text = (await resp.text()).trim();
          if (!text) throw new Error('Empty config');
          this.configQrModal.content = text;
          this.configQrModal.loading = false;
          this.$nextTick(() => {
            try {
              const canvas = document.getElementById('config-qr-canvas');
              if (canvas) {
                new QRious({ element: canvas, value: text, size: 280, level: 'L' });
              }
            } catch (e) {
              this.configQrModal.error = 'QR render failed';
            }
          });
        } catch (e) {
          this.configQrModal.loading = false;
          this.configQrModal.error = (e && e.message) ? e.message : 'Failed to load config';
        }
      },
      open,
      linkName,
      linkProtocol,
      i18nLabel(key) {
        return '{{ i18n "' + key + '" }}';
      },
      async registerCurrentIp() {
        if (!dnsBaseUrl) return;
        this.dnsLoading = true;
        try {
          const resp = await fetch(dnsBaseUrl + '/dns/register', { method: 'POST', headers: { 'Accept': 'application/json' } });
          const body = await resp.json();
          if (body && body.success) {
            if (body.obj) this.smartDns = body.obj;
            Vue.prototype.$message.success(dnsMsgs.ok);
          } else {
            const msg = (body && body.code === 'ip_limit_reached') ? dnsMsgs.limit : ((body && body.msg) || dnsMsgs.err);
            Vue.prototype.$message.error(msg);
          }
        } catch (e) {
          Vue.prototype.$message.error(dnsMsgs.err);
        } finally {
          this.dnsLoading = false;
        }
      },
      async removeRegisteredIp(ip) {
        if (!dnsBaseUrl || !ip) return;
        this.dnsLoading = true;
        try {
          const resp = await fetch(dnsBaseUrl + '/dns/remove', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
            body: JSON.stringify({ ip }),
          });
          const body = await resp.json();
          if (body && body.success) {
            if (body.obj) this.smartDns = body.obj;
            Vue.prototype.$message.success(dnsMsgs.removed);
          } else {
            Vue.prototype.$message.error((body && body.msg) || dnsMsgs.err);
          }
        } catch (e) {
          Vue.prototype.$message.error(dnsMsgs.err);
        } finally {
          this.dnsLoading = false;
        }
      },
    },
  });
})();
