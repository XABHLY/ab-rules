(function () {
  "use strict";

  var GH_REPO = "XABHLY/ab-rules";
  var MIRROR_BASE = "/rules/dist";
  var GH_BASE = "https://github.com/" + GH_REPO + "/releases/download/stable";

  var state = {
    tab: "shadowrocket",
    mode: "whitelist",
    baseUrl: MIRROR_BASE,
    sourceLabel: "本站镜像",
    manifest: null,
  };

  var CATALOG = {
    shadowrocket: function (mode, base) {
      var suffix = mode === "blacklist" ? "blacklist" : "whitelist";
      var modeLabel = mode === "blacklist" ? "黑名单兜底直连" : "白名单兜底代理";
      return [
        {
          id: "sr-grouped-" + suffix,
          title: "多策略组稳定出口版（推荐）",
          badge: modeLabel,
          desc: "为 AI（OpenAI/Claude/Gemini）与海外金融（PayPal/Stripe）划分独立固定手动出口，避免自动切换触发风控；内建防泄漏 DoH、Tailscale 与校园网 Real-IP 旁路。",
          relPath: "shadowrocket/ab-rules-sr-grouped-" + suffix + ".conf",
          primary: true,
        },
        {
          id: "sr-lite-" + suffix,
          title: "极简三出口版（PROXY / DIRECT / REJECT）",
          badge: "单节点友好",
          desc: "不建细分策略组，所有精细分类直接映射到 PROXY / DIRECT / REJECT，适合单台自建 VPS 或习惯在主页手动切换单一节点的用户。",
          relPath: "shadowrocket/ab-rules-sr-lite-" + suffix + ".conf",
          primary: false,
        },
      ];
    },
    v2rayn_xray: function (mode, base) {
      var suffix = mode === "blacklist" ? "blacklist" : "whitelist";
      var modeLabel = mode === "blacklist" ? "黑名单模式" : "白名单模式";
      return [
        {
          id: "v2rayn-xray-" + suffix,
          title: "v2rayN 原生路由集 JSON（一键导入）",
          badge: "Xray 26.x · " + modeLabel,
          desc: "严格符合 v2rayN 路由导入 Schema，直接映射到内建 direct / proxy / block 出站，导入即生效，无需手工修改出站标签。",
          relPath: "v2rayn/xray/ab-rules-v2rayn-" + suffix + ".json",
          primary: true,
        },
        {
          id: "v2rayn-xray-dns",
          title: "Xray 防泄漏分流 DNS 模板",
          badge: "防 DNS 泄漏",
          desc: "国内域名走阿里/腾讯加密 DNS，海外代理域名走 Cloudflare/Google DoH，校园网 *.edu.cn 与 Tailscale *.ts.net 交由本机系统 DNS。",
          relPath: "v2rayn/xray/ab-rules-xray-dns.json",
          primary: false,
        },
        {
          id: "v2rayn-xray-multi",
          title: "Xray 进阶多稳定出口模板",
          badge: "进阶多节点",
          desc: "面向在 v2rayN 配置了多落地出站的用户，将 AI、海外金融、开发、游戏与流媒体映射至独立出站标签（不含任何节点凭据）。",
          relPath: "v2rayn/xray/ab-rules-v2rayn-multi-egress.json",
          primary: false,
        },
      ];
    },
    v2rayn_singbox: function (mode, base) {
      var suffix = mode === "blacklist" ? "blacklist" : "whitelist";
      return [
        {
          id: "sb-manifest",
          title: "v2rayN 自定义 sing-box rule-set 清单",
          badge: "sing-box 1.14 · .srs",
          desc: "适配 sing-box 1.12+/1.14 现代 rule_set 架构，直接引用经真实 sing-box 二进制编译校验的 .srs 规则集。",
          relPath: "v2rayn/sing-box/v2rayn-singbox-ruleset-manifest.json",
          primary: true,
        },
        {
          id: "sb-full-" + suffix,
          title: "sing-box 1.14 完整现代路由与 DNS 模板",
          badge: mode === "blacklist" ? "黑名单模板" : "白名单模板",
          desc: "全面采用 action: route/reject/hijack-dns 与 rule_set v3 语法，零弃用字段，经 sing-box check 校验通过（出站为安全占位符）。",
          relPath: "v2rayn/sing-box/ab-rules-singbox-1.14-" + suffix + ".json",
          primary: false,
        },
      ];
    },
    lists: function (_mode, _base) {
      var items = [
        ["tailscale_direct", "Tailscale 内网直连", "100.64.0.0/10、fd7a:115c:a1e0::/48 与 *.ts.net"],
        ["lan_private", "局域网与私有地址", "RFC1918、localhost、*.local 与路由器管理域"],
        ["tailscale_control", "Tailscale 控制面 / DERP", "login / controlplane / DERP 中继，可按需切代理"],
        ["campus_cn_edu", "通用校园网与学术库", "*.edu.cn、知网/万方/学堂在线及高校开源镜像站"],
        ["reject_lite", "轻量防误杀广告拦截", "精选广告追踪域，白名单保护微信/支付宝/银行与 SSO"],
        ["finance_cn", "国内金融与支付直连", "支付宝、微信支付、银联、国有与主流股份制银行"],
        ["finance_global", "海外金融固定出口", "PayPal、Stripe、Wise、国际银行与券商（防风控）"],
        ["ai_cn_direct", "国内大模型直连例外", "DeepSeek、Kimi、通义、智谱、豆包等避免绕路"],
        ["ai_services", "国际 AI 稳定出口", "OpenAI、Claude、Gemini、Copilot、Cursor、Perplexity 等"],
        ["dev_tools", "开发工具与云平台", "GitHub、npm、PyPI、Docker、Cloudflare、Vercel、AWS/GCP"],
        ["gaming_direct", "游戏下载 CDN 与国服直连", "Steam/Epic/Xbox/PS 大文件下载 CDN 与国服联机"],
        ["gaming_proxy", "国际游戏商店与社区", "Steam 商店社区、Epic、PSN、Xbox、Nintendo、Discord"],
        ["streaming_cn", "国内流媒体直连", "Bilibili、网易云、QQ 音乐、爱奇艺、腾讯视频等"],
        ["streaming_global", "国际流媒体", "YouTube、Netflix、Disney+、Spotify、TikTok、Twitch 等"],
        ["cn_direct", "中国大陆直连底座", "融合 Loyalsoldier/blackmatrix7 权威 CN 域名 + GEOIP,CN"],
        ["gfw_proxy", "黑名单核心海外站点", "黑名单模式专用，白名单模式未命中默认走代理"],
      ];
      return items.map(function (it) {
        return {
          id: "list-" + it[0],
          title: it[1],
          badge: "RULE-SET",
          desc: it[2],
          relPath: "shadowrocket/lists/" + it[0] + ".list",
          primary: false,
        };
      });
    },
  };

  function absUrl(relPath) {
    if (state.baseUrl.indexOf("http") === 0) {
      var flatName = relPath.split("/").pop() || relPath;
      return state.baseUrl + "/" + flatName;
    }
    return window.location.origin + state.baseUrl + "/" + relPath;
  }

  function showToast(msg) {
    var old = document.getElementById("rules-toast");
    if (old) old.remove();
    var el = document.createElement("div");
    el.id = "rules-toast";
    el.className = "rules-toast";
    el.setAttribute("role", "status");
    el.textContent = msg;
    document.body.appendChild(el);
    window.setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 2200);
  }

  function copyText(text, label) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () {
          showToast("已复制链接：" + label);
        },
        function () {
          fallbackCopy(text, label);
        }
      );
      return;
    }
    fallbackCopy(text, label);
  }

  function fallbackCopy(text, label) {
    var area = document.createElement("textarea");
    area.value = text;
    area.className = "copy-fallback";
    area.setAttribute("readonly", "readonly");
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      showToast("已复制链接：" + label);
    } catch (_e) {
      showToast("自动复制受限，请手动选择 URL 复制");
    }
    area.remove();
  }

  function renderCards() {
    var wrap = document.getElementById("rules-cards");
    if (!wrap) return;
    var factory = CATALOG[state.tab] || CATALOG.shadowrocket;
    var list = factory(state.mode, state.baseUrl);
    wrap.innerHTML = "";

    list.forEach(function (item) {
      var url = absUrl(item.relPath);
      var card = document.createElement("article");
      card.className = "rules-card";

      var head = document.createElement("div");
      head.className = "rules-card-head";
      var h3 = document.createElement("h3");
      h3.textContent = item.title;
      var badge = document.createElement("span");
      badge.className = "rules-badge";
      badge.textContent = item.badge;
      head.appendChild(h3);
      head.appendChild(badge);

      var p = document.createElement("p");
      p.textContent = item.desc;

      var urlBox = document.createElement("div");
      urlBox.className = "rules-url-box";
      urlBox.textContent = url;

      var actions = document.createElement("div");
      actions.className = "rules-card-actions";

      var copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = item.primary ? "rules-btn rules-btn--primary" : "rules-btn";
      copyBtn.textContent = "复制导入链接";
      copyBtn.addEventListener("click", function () {
        copyText(url, item.title);
      });

      var dlLink = document.createElement("a");
      dlLink.className = "rules-btn";
      dlLink.href = url;
      dlLink.download = item.relPath.split("/").pop() || "";
      dlLink.textContent = "直接下载";

      actions.appendChild(copyBtn);
      actions.appendChild(dlLink);

      card.appendChild(head);
      card.appendChild(p);
      card.appendChild(urlBox);
      card.appendChild(actions);
      wrap.appendChild(card);
    });
  }

  function renderMeta(manifest, sourceLabel) {
    var verEl = document.getElementById("meta-version");
    var countEl = document.getElementById("meta-count");
    var srcEl = document.getElementById("meta-source");
    var sbEl = document.getElementById("meta-singbox");

    if (verEl) verEl.textContent = (manifest && manifest.version) || "v1.0.0";
    if (countEl) {
      var total = manifest && (manifest.total_rules || (manifest.stats && manifest.stats.total_rules));
      countEl.textContent = total ? String(total) + " 条" : "16 类精细规则";
    }
    if (srcEl) srcEl.textContent = sourceLabel;
    if (sbEl) {
      var verified =
        manifest &&
        (manifest.singbox_compiled !== undefined ? manifest.singbox_compiled : manifest.singbox_verified);
      sbEl.textContent =
        verified === true ? "sing-box 1.14 ✓" : verified === false ? "仅 JSON 产物" : "待校验";
    }
  }

  function fetchManifest() {
    fetch(MIRROR_BASE + "/manifest.json", { cache: "no-store" })
      .then(function (r) {
        if (!r.ok) throw new Error("mirror unavailable");
        return r.json();
      })
      .then(function (data) {
        state.manifest = data;
        state.baseUrl = MIRROR_BASE;
        state.sourceLabel = "AB Space 本地镜像";
        renderMeta(data, state.sourceLabel);
        renderCards();
      })
      .catch(function () {
        state.baseUrl = GH_BASE;
        state.sourceLabel = "GitHub Releases 回退源";
        renderMeta(null, state.sourceLabel);
        renderCards();
      });
  }

  function bindControls() {
    var tabs = document.querySelectorAll("[data-rules-tab]");
    tabs.forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.tab = btn.getAttribute("data-rules-tab") || "shadowrocket";
        tabs.forEach(function (other) {
          other.setAttribute("aria-selected", other === btn ? "true" : "false");
        });
        renderCards();
      });
    });

    var modes = document.querySelectorAll("[data-rules-mode]");
    modes.forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.mode = btn.getAttribute("data-rules-mode") || "whitelist";
        modes.forEach(function (other) {
          other.setAttribute("aria-pressed", other === btn ? "true" : "false");
        });
        renderCards();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindControls();
    renderCards();
    fetchManifest();
  });
})();
