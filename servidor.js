// Metro Certo: servidor do app para a Nuvemshop (Cloudflare Worker)
// Rotas:
//   GET  /                         status
//   GET  /instalar?code=...        retorno da instalação (OAuth): guarda o token e abre o painel
//   GET  /entrar                   manda o lojista autorizar de novo para abrir o painel
//   GET  /painel                   painel de produtos do lojista
//   GET  /painel/produtos          (sessão) lista os produtos da loja com a configuração de cada um
//   POST /painel/config            (sessão) salva ou remove a configuração de um produto
//   GET  /api/config?loja=&produto= configuração pública lida pela calculadora na loja
//   GET  /main.min.js              script da calculadora (NubeSDK)
//   POST /lgpd/store-redact | customers-redact | customers-data-request
// Variáveis: APP_ID (texto), CLIENT_SECRET (segredo), LOJAS (KV)

const TOKEN_URL = "https://www.nuvemshop.com.br/apps/authorize/token";
const API = "https://api.nuvemshop.com.br/2025-03";
const UA = "Metro Certo (potehvhtrabalho@gmail.com)";
const SESSAO_HORAS = 12;
const MODOS = ["area", "linear", "rolo"];
const UNIDADES = ["caixa", "peca", "placa", "barra", "rolo", "unidade"];

const CORS = { "access-control-allow-origin": "*", "access-control-allow-methods": "GET, OPTIONS" };
const json = (dados, status = 200, extra = {}) =>
  new Response(JSON.stringify(dados), { status, headers: { "content-type": "application/json; charset=utf-8", ...extra } });

const pagina = (titulo, texto, status = 200) =>
  new Response(
    `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Metro Certo</title></head>` +
      `<body style="font:17px/1.55 system-ui,sans-serif;max-width:560px;margin:12vh auto;padding:0 20px;color:#15171c">` +
      `<h1 style="font-size:28px;line-height:1.15">${titulo}</h1><p>${texto}</p></body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8" } }
  );

/* ---------- assinatura e sessão ---------- */
async function hmacBytes(segredo, dados) {
  const chave = await crypto.subtle.importKey("raw", new TextEncoder().encode(segredo), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", chave, typeof dados === "string" ? new TextEncoder().encode(dados) : dados));
}
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
function iguais(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function criarSessao(env, loja) {
  const exp = Date.now() + SESSAO_HORAS * 3600e3;
  const base = `${loja}.${exp}`;
  return `${base}.${hex(await hmacBytes(env.CLIENT_SECRET, "sessao:" + base))}`;
}
async function lerSessao(req, env) {
  const c = (req.headers.get("cookie") || "").split(/;\s*/).find((x) => x.startsWith("mc_sessao="));
  if (!c || !env.CLIENT_SECRET) return null;
  const [loja, exp, ass] = c.slice(10).split(".");
  if (!loja || !exp || !ass || Number(exp) < Date.now()) return null;
  const certo = hex(await hmacBytes(env.CLIENT_SECRET, `sessao:${loja}.${exp}`));
  return iguais(certo, ass) ? loja : null;
}

/* ---------- instalação ---------- */
async function instalar(url, env) {
  const code = url.searchParams.get("code");
  if (!code) return pagina("Falta o código de instalação", "Instale o Metro Certo pela loja de aplicativos da Nuvemshop.", 400);
  if (!env.CLIENT_SECRET || !env.APP_ID) return pagina("Servidor em configuração", "O Metro Certo ainda está sendo configurado. Tente de novo em alguns minutos.", 503);

  const r = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_id: String(env.APP_ID), client_secret: env.CLIENT_SECRET, grant_type: "authorization_code", code }),
  });
  const d = await r.json().catch(() => ({}));
  const loja = d.user_id || d.store_id;
  if (!r.ok || !d.access_token || !loja) {
    console.log("instalação falhou", r.status, JSON.stringify({ erro: d.error, descricao: d.error_description }));
    return pagina("Não foi possível concluir a instalação", "Tente instalar de novo pela loja de aplicativos. Se continuar, escreva para potehvhtrabalho@gmail.com.", 502);
  }
  await env.LOJAS.put(`loja:${loja}`, JSON.stringify({ token: d.access_token, scope: d.scope || "", instalado: new Date().toISOString() }));
  console.log("loja autorizada", loja);
  return new Response(null, {
    status: 302,
    headers: {
      location: "/painel",
      "set-cookie": `mc_sessao=${await criarSessao(env, loja)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSAO_HORAS * 3600}`,
    },
  });
}

/* ---------- API da Nuvemshop ---------- */
async function produtosDaLoja(env, loja) {
  const dados = JSON.parse((await env.LOJAS.get(`loja:${loja}`)) || "null");
  if (!dados) return null;
  const todos = [];
  for (let pagina = 1; pagina <= 5; pagina++) {
    const r = await fetch(`${API}/${loja}/products?per_page=200&page=${pagina}&fields=id,name,images,variants`, {
      headers: { Authorization: `Bearer ${dados.token}`, "User-Agent": UA },
    });
    if (r.status === 404) break; // sem mais páginas
    if (!r.ok) throw new Error(`API ${r.status}`);
    const lista = await r.json();
    todos.push(...lista);
    if (lista.length < 200) break;
  }
  return todos;
}

const textoLocal = (v) => (typeof v === "string" ? v : v ? v.pt || v.es || v.en || Object.values(v)[0] || "" : "");

function limparConfig(c) {
  if (!c || !MODOS.includes(c.modo)) return null;
  const num = (v, min, max) => {
    const n = Number(String(v ?? "").replace(",", "."));
    return Number.isFinite(n) && n >= min && n <= max ? Math.round(n * 1000) / 1000 : null;
  };
  const out = { modo: c.modo, unidade: UNIDADES.includes(c.unidade) ? c.unidade : "unidade" };
  if (c.modo === "area") {
    out.cobertura = num(c.cobertura, 0.001, 1000);
    out.perda = num(c.perda, 0, 100) ?? 10;
    if (!out.cobertura) return { erro: "Informe quantos m² cada unidade cobre." };
  } else if (c.modo === "linear") {
    out.comprimento = num(c.comprimento, 0.001, 1000);
    out.perda = num(c.perda, 0, 100) ?? 10;
    if (!out.comprimento) return { erro: "Informe o comprimento de cada unidade em metros." };
  } else {
    out.larguraRolo = num(c.larguraRolo, 0.01, 10);
    out.comprimentoRolo = num(c.comprimentoRolo, 0.1, 100);
    out.rapport = num(c.rapport, 0, 200) ?? 0;
    if (!out.larguraRolo || !out.comprimentoRolo) return { erro: "Informe a largura e o comprimento do rolo em metros." };
  }
  return out;
}

/* ---------- LGPD ---------- */
async function lgpd(req, env, tipo) {
  const corpo = await req.arrayBuffer();
  const assinatura = (req.headers.get("x-linkedstore-hmac-sha256") || "").trim();
  let valida = false;
  if (env.CLIENT_SECRET && assinatura) {
    const b = await hmacBytes(env.CLIENT_SECRET, corpo);
    valida = iguais(hex(b), assinatura.toLowerCase()) || iguais(btoa(String.fromCharCode(...b)), assinatura);
  }
  let d = {};
  try { d = JSON.parse(new TextDecoder().decode(corpo)); } catch { /* corpo vazio */ }
  console.log("lgpd", tipo, "loja", d.store_id, "assinatura válida", valida);
  if (tipo === "store-redact" && valida && d.store_id) {
    await env.LOJAS.delete(`loja:${d.store_id}`);
    let cursor;
    do {
      const lista = await env.LOJAS.list({ prefix: `cfg:${d.store_id}:`, cursor });
      await Promise.all(lista.keys.map((k) => env.LOJAS.delete(k.name)));
      cursor = lista.list_complete ? undefined : lista.cursor;
    } while (cursor);
  }
  return json({ ok: true });
}

/* ---------- roteamento ---------- */
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const rota = url.pathname.replace(/\/+$/, "") || "/";
    const m = req.method;

    if (m === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (m === "GET" && rota === "/") return pagina("Metro Certo", "Servidor do app Metro Certo para a Nuvemshop. Está tudo funcionando.");
    if (m === "GET" && rota === "/instalar") return instalar(url, env);
    if (m === "GET" && rota === "/entrar") return Response.redirect(`https://www.nuvemshop.com.br/apps/${env.APP_ID}/authorize`, 302);
    if (m === "GET" && rota === "/main.min.js")
      return new Response(SCRIPT_LOJA, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "public, max-age=60", ...CORS } });

    if (m === "GET" && rota === "/api/config") {
      const loja = (url.searchParams.get("loja") || "").replace(/\D/g, "");
      const produto = (url.searchParams.get("produto") || "").replace(/\D/g, "");
      if (!loja || !produto) return json({ config: null }, 400, CORS);
      const cfg = await env.LOJAS.get(`cfg:${loja}:${produto}`, "json");
      return json({ config: cfg || null }, 200, { ...CORS, "cache-control": "public, max-age=30" });
    }

    if (rota === "/painel" || rota.startsWith("/painel/")) {
      const loja = await lerSessao(req, env);
      if (m === "GET" && rota === "/painel") {
        if (!loja) return Response.redirect(`${url.origin}/entrar`, 302);
        return new Response(PAINEL_HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (!loja) return json({ erro: "Sessão expirada. Abra o painel de novo pelo admin da loja." }, 401);
      if (m === "GET" && rota === "/painel/produtos") {
        let produtos;
        try { produtos = await produtosDaLoja(env, loja); } catch (e) {
          console.log("erro produtos", loja, e.message);
          return json({ erro: "Não foi possível ler os produtos da loja agora. Tente de novo em instantes." }, 502);
        }
        if (!produtos) return json({ erro: "O app não está instalado nesta loja." }, 403);
        const lista = await Promise.all(
          produtos.map(async (p) => ({
            id: p.id,
            nome: textoLocal(p.name),
            imagem: p.images && p.images[0] ? p.images[0].src : "",
            preco: p.variants && p.variants[0] ? p.variants[0].price : null,
            config: await env.LOJAS.get(`cfg:${loja}:${p.id}`, "json"),
          }))
        );
        return json({ loja, produtos: lista });
      }
      if (m === "POST" && rota === "/painel/config") {
        const d = await req.json().catch(() => ({}));
        const produto = String(d.produto || "").replace(/\D/g, "");
        if (!produto) return json({ erro: "Produto inválido." }, 400);
        if (d.config === null) {
          await env.LOJAS.delete(`cfg:${loja}:${produto}`);
          return json({ ok: true, config: null });
        }
        const cfg = limparConfig(d.config);
        if (!cfg) return json({ erro: "Escolha o tipo de produto." }, 400);
        if (cfg.erro) return json({ erro: cfg.erro }, 400);
        await env.LOJAS.put(`cfg:${loja}:${produto}`, JSON.stringify(cfg));
        return json({ ok: true, config: cfg });
      }
    }

    if (m === "POST" && rota.startsWith("/lgpd/")) {
      const tipo = rota.slice(6);
      if (["store-redact", "customers-redact", "customers-data-request"].includes(tipo)) return lgpd(req, env, tipo);
    }
    return json({ erro: "Rota não encontrada" }, 404);
  },
};

const PAINEL_HTML = "<!doctype html>\n<html lang=\"pt-BR\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Metro Certo, painel de produtos</title>\n<style>\n:root{--bg:#f4f6f8;--card:#fff;--ink:#15171c;--mut:#5b6472;--rule:#e3e7ec;--acc:#0b63ce;--ok:#0f7b45;--err:#b42318}\n*{box-sizing:border-box}\nbody{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,\"Segoe UI\",sans-serif}\nheader{background:var(--card);border-bottom:1px solid var(--rule);padding:16px max(4vw,16px)}\nheader b{font-size:20px}header span{color:var(--mut);margin-left:8px}\nmain{max-width:920px;margin:0 auto;padding:24px max(4vw,16px) 64px}\nh1{font-size:26px;line-height:1.2;margin:0 0 6px}\n.intro{color:var(--mut);margin:0 0 20px;max-width:62ch}\n.busca{width:100%;font:inherit;padding:12px 14px;border:1px solid var(--rule);border-radius:10px;background:var(--card);margin-bottom:16px}\n.lista{display:grid;gap:10px}\n.prod{background:var(--card);border:1px solid var(--rule);border-radius:12px}\n.topo{display:grid;grid-template-columns:56px minmax(0,1fr) auto;gap:14px;align-items:center;padding:12px 14px}\n.topo img,.ph{width:56px;height:56px;border-radius:8px;object-fit:cover;background:var(--bg)}\n.nome{font-weight:600;overflow-wrap:anywhere}\n.st{font-size:14px;color:var(--mut)}.st.on{color:var(--ok)}\nbutton{font:inherit;font-weight:600;min-height:42px;padding:0 16px;border-radius:999px;border:1px solid var(--rule);background:var(--card);color:var(--ink);cursor:pointer}\nbutton.pri{background:var(--acc);border-color:var(--acc);color:#fff}\nbutton.del{color:var(--err)}\nbutton:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #9cc3f2;outline-offset:2px}\nform{border-top:1px solid var(--rule);padding:16px 14px;display:grid;gap:14px}\n.tipos{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}\n.tipos label{border:1px solid var(--rule);border-radius:10px;padding:10px 12px;cursor:pointer;display:grid;gap:2px}\n.tipos label:has(input:checked){border-color:var(--acc);box-shadow:0 0 0 1px var(--acc)}\n.tipos input{position:absolute;opacity:0}.tipos b{font-size:15px}.tipos small{color:var(--mut)}\n.campos{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px}\n.campos label{display:grid;gap:4px;font-size:14px;font-weight:600}\n.campos input,.campos select{font:inherit;font-weight:400;min-height:42px;padding:0 10px;border:1px solid var(--rule);border-radius:8px;background:#fff}\n.ex{background:var(--bg);border-radius:8px;padding:10px 12px;font-size:15px}\n.acoes{display:flex;flex-wrap:wrap;gap:8px}\n.msg{font-size:15px}.msg.err{color:var(--err)}.msg.ok{color:var(--ok)}\n.vazio{background:var(--card);border:1px dashed var(--rule);border-radius:12px;padding:28px;text-align:center;color:var(--mut)}\n@media(max-width:640px){.tipos{grid-template-columns:minmax(0,1fr)}.topo{grid-template-columns:48px minmax(0,1fr)}.topo button{grid-column:1/-1}.topo img,.ph{width:48px;height:48px}}\n</style>\n</head>\n<body>\n<header><b>Metro Certo</b><span>Painel de produtos</span></header>\n<main>\n  <h1>Escolha onde a calculadora aparece</h1>\n  <p class=\"intro\">Configure as medidas de cada produto. O cliente vê a calculadora na página do produto, logo abaixo do botão de comprar, e a quantidade certa vai direto para o carrinho.</p>\n  <input class=\"busca\" id=\"busca\" type=\"search\" placeholder=\"Buscar produto pelo nome\" aria-label=\"Buscar produto\">\n  <div class=\"lista\" id=\"lista\"><p class=\"vazio\">Carregando seus produtos…</p></div>\n</main>\n<script>\n{\nconst $ = (s, r = document) => r.querySelector(s);\nconst UN = { caixa: \"Caixa\", peca: \"Peça\", placa: \"Placa\", barra: \"Barra\", rolo: \"Rolo\", unidade: \"Unidade\" };\nconst PL = { caixa: [\"caixa\", \"caixas\"], peca: [\"peça\", \"peças\"], placa: [\"placa\", \"placas\"], barra: [\"barra\", \"barras\"], rolo: [\"rolo\", \"rolos\"], unidade: [\"unidade\", \"unidades\"] };\nconst nomeUn = (c, n) => (PL[c.unidade] || PL.unidade)[n === 1 ? 0 : 1];\nconst TIPOS = [\n  [\"area\", \"Piso ou revestimento\", \"Vendido por m²\"],\n  [\"linear\", \"Rodapé ou perfil\", \"Vendido por metro\"],\n  [\"rolo\", \"Papel de parede\", \"Vendido por rolo\"],\n];\nconst PADRAO = { area: { unidade: \"caixa\", perda: 10 }, linear: { unidade: \"barra\", perda: 10 }, rolo: { unidade: \"rolo\", larguraRolo: 0.53, comprimentoRolo: 10, rapport: 0 } };\nlet produtos = [];\nlet aberto = null;\nconst br = (n) => Number(n).toLocaleString(\"pt-BR\", { maximumFractionDigits: 3 });\nconst num = (v) => { const n = Number(String(v ?? \"\").trim().replace(/\\./g, \"\").replace(\",\", \".\")); return Number.isFinite(n) ? n : NaN; };\n\nfunction resumo(c) {\n  if (!c) return \"Sem calculadora\";\n  const u = UN[c.unidade] || \"Unidade\";\n  if (c.modo === \"area\") return `Ativa: ${u.toLowerCase()} com ${br(c.cobertura)} m², perda de ${br(c.perda)}%`;\n  if (c.modo === \"linear\") return `Ativa: ${u.toLowerCase()} com ${br(c.comprimento)} m, perda de ${br(c.perda)}%`;\n  return `Ativa: rolo de ${br(c.larguraRolo)} × ${br(c.comprimentoRolo)} m`;\n}\n\nfunction exemplo(c) {\n  const up = (x) => Math.ceil(x - 1e-9);\n  if (c.modo === \"area\") {\n    const cob = num(c.cobertura); if (!(cob > 0)) return \"\";\n    const n = up(12 * (1 + (num(c.perda) || 0) / 100) / cob);\n    return `Exemplo: um cômodo de 3 × 4 m (12 m²) vai mostrar ${n} ${nomeUn(c, n)}.`;\n  }\n  if (c.modo === \"linear\") {\n    const comp = num(c.comprimento); if (!(comp > 0)) return \"\";\n    const n = up(14 * (1 + (num(c.perda) || 0) / 100) / comp);\n    return `Exemplo: 14 m de parede vão mostrar ${n} ${nomeUn(c, n)}.`;\n  }\n  const lr = num(c.larguraRolo), cr = num(c.comprimentoRolo), rp = num(c.rapport) || 0;\n  if (!(lr > 0 && cr > 0)) return \"\";\n  const faixas = up(4 / lr), porRolo = Math.floor(cr / (2.6 + rp / 100 + 0.1) + 1e-9);\n  if (porRolo < 1) return \"Com essas medidas, uma faixa de 2,60 m não cabe no rolo.\";\n  const n = up(faixas / porRolo);\n  return `Exemplo: uma parede de 4 × 2,60 m vai mostrar ${n} ${n === 1 ? \"rolo\" : \"rolos\"} (${faixas} faixas, ${porRolo} por rolo).`;\n}\n\nfunction camposHTML(c) {\n  const sel = `<label>Vendido por<select name=\"unidade\">${Object.entries(UN).map(([k, v]) => `<option value=\"${k}\"${c.unidade === k ? \" selected\" : \"\"}>${v}</option>`).join(\"\")}</select></label>`;\n  const inp = (n, rot, v, dica) => `<label>${rot}<input name=\"${n}\" inputmode=\"decimal\" value=\"${v ?? \"\"}\" placeholder=\"${dica}\"></label>`;\n  if (c.modo === \"area\") return sel + inp(\"cobertura\", \"m² por unidade\", c.cobertura && br(c.cobertura), \"ex.: 2,16\") + inp(\"perda\", \"Margem de perda (%)\", br(c.perda ?? 10), \"ex.: 10\");\n  if (c.modo === \"linear\") return sel + inp(\"comprimento\", \"Metros por unidade\", c.comprimento && br(c.comprimento), \"ex.: 2,40\") + inp(\"perda\", \"Margem de perda (%)\", br(c.perda ?? 10), \"ex.: 10\");\n  return inp(\"larguraRolo\", \"Largura do rolo (m)\", br(c.larguraRolo ?? 0.53), \"ex.: 0,53\") + inp(\"comprimentoRolo\", \"Comprimento do rolo (m)\", br(c.comprimentoRolo ?? 10), \"ex.: 10\") + inp(\"rapport\", \"Rapport (cm)\", br(c.rapport ?? 0), \"0 se não tiver\");\n}\n\nfunction lerForm(f, modo) {\n  const c = { modo };\n  f.querySelectorAll(\".campos [name]\").forEach((el) => { c[el.name] = el.value; });\n  if (modo === \"rolo\") c.unidade = \"rolo\";\n  return c;\n}\n\nfunction formHTML(p) {\n  const c = { ...(PADRAO[(p.config || {}).modo || \"area\"]), ...(p.config || { modo: \"area\" }) };\n  return `<form data-id=\"${p.id}\">\n    <div class=\"tipos\" role=\"radiogroup\" aria-label=\"Tipo de produto\">${TIPOS.map(([k, t, s]) => `<label><input type=\"radio\" name=\"modo\" value=\"${k}\"${c.modo === k ? \" checked\" : \"\"}><b>${t}</b><small>${s}</small></label>`).join(\"\")}</div>\n    <div class=\"campos\">${camposHTML(c)}</div>\n    <p class=\"ex\" aria-live=\"polite\"></p>\n    <p class=\"msg\" role=\"status\"></p>\n    <div class=\"acoes\"><button class=\"pri\" type=\"submit\">Salvar</button>${p.config ? '<button class=\"del\" type=\"button\" data-acao=\"remover\">Remover calculadora</button>' : \"\"}<button type=\"button\" data-acao=\"fechar\">Cancelar</button></div>\n  </form>`;\n}\n\nfunction render() {\n  const q = $(\"#busca\").value.trim().toLowerCase();\n  const lista = $(\"#lista\");\n  const vis = produtos.filter((p) => !q || p.nome.toLowerCase().includes(q));\n  if (!produtos.length) { lista.innerHTML = '<p class=\"vazio\">Sua loja ainda não tem produtos. Cadastre um produto no admin da Nuvemshop e volte aqui.</p>'; return; }\n  if (!vis.length) { lista.innerHTML = '<p class=\"vazio\">Nenhum produto com esse nome.</p>'; return; }\n  lista.innerHTML = \"\";\n  for (const p of vis) {\n    const el = document.createElement(\"div\");\n    el.className = \"prod\";\n    el.innerHTML = `<div class=\"topo\">${p.imagem ? '<img alt=\"\">' : '<div class=\"ph\"></div>'}<div><div class=\"nome\"></div><div class=\"st${p.config ? \" on\" : \"\"}\"></div></div><button type=\"button\" data-acao=\"abrir\">${p.config ? \"Editar\" : \"Configurar\"}</button></div>`;\n    if (p.imagem) el.querySelector(\"img\").src = p.imagem;\n    el.querySelector(\".nome\").textContent = p.nome || \"Produto sem nome\";\n    el.querySelector(\".st\").textContent = resumo(p.config);\n    el.querySelector(\"[data-acao=abrir]\").onclick = () => { aberto = aberto === p.id ? null : p.id; render(); };\n    if (aberto === p.id) { el.insertAdjacentHTML(\"beforeend\", formHTML(p)); ligar(el.querySelector(\"form\"), p); }\n    lista.appendChild(el);\n  }\n}\n\nfunction ligar(f, p) {\n  const atualizar = () => { f.querySelector(\".ex\").textContent = exemplo(lerForm(f, f.modo.value)); };\n  f.querySelectorAll(\"input[name=modo]\").forEach((r) => r.onchange = () => {\n    f.querySelector(\".campos\").innerHTML = camposHTML({ ...PADRAO[r.value], modo: r.value });\n    f.querySelectorAll(\".campos [name]\").forEach((x) => x.oninput = atualizar);\n    atualizar();\n  });\n  f.querySelectorAll(\".campos [name]\").forEach((x) => x.oninput = atualizar);\n  atualizar();\n  f.querySelector(\"[data-acao=fechar]\").onclick = () => { aberto = null; render(); };\n  const rem = f.querySelector(\"[data-acao=remover]\");\n  if (rem) rem.onclick = () => salvar(f, p, null);\n  f.onsubmit = (e) => { e.preventDefault(); salvar(f, p, lerForm(f, f.modo.value)); };\n}\n\nasync function salvar(f, p, config) {\n  const msg = f.querySelector(\".msg\");\n  msg.className = \"msg\"; msg.textContent = \"Salvando…\";\n  try {\n    const r = await fetch(\"/painel/config\", { method: \"POST\", headers: { \"content-type\": \"application/json\" }, body: JSON.stringify({ produto: p.id, config }) });\n    const d = await r.json();\n    if (!r.ok) throw new Error(d.erro || \"Não foi possível salvar.\");\n    p.config = d.config; aberto = null; render();\n  } catch (e) { msg.className = \"msg err\"; msg.textContent = e.message; }\n}\n\nasync function carregar() {\n  try {\n    const r = await fetch(\"/painel/produtos\");\n    const d = await r.json();\n    if (!r.ok) throw new Error(d.erro || \"Não foi possível carregar os produtos.\");\n    produtos = d.produtos; render();\n  } catch (e) {\n    $(\"#lista\").innerHTML = '<p class=\"vazio\"></p>';\n    $(\"#lista .vazio\").textContent = e.message;\n  }\n}\n$(\"#busca\").oninput = render;\ncarregar();\n}\n</script>\n</body>\n</html>\n";
const SCRIPT_LOJA = "var K=Object.defineProperty;var U=(e,t,r)=>t in e?K(e,t,{enumerable:!0,configurable:!0,writable:!0,value:r}):e[t]=r;var A=(e,t,r)=>U(e,typeof t!=\"symbol\"?t+\"\":t,r);var b=new WeakMap;function Y(e){if(typeof e!=\"object\"||e===null)return;let{type:t,__internalId:r}=e;return t===\"signal\"&&typeof r==\"string\"?r:void 0}function Q(e){let r=(Array.isArray(e)?e:[e]).map(Y).filter(Boolean);return r.length>0?`[children:${r.join(\",\")}]`:\"[children]\"}function J(e){return JSON.stringify(e,(t,r)=>{if(t===\"children\"&&typeof r!=\"string\")return Q(r);if(typeof r==\"function\"){if(b.has(r))return b.get(r);let l=`[${r.toString()}]`;return b.set(r,l),l}return r})}function Z(e){let t=5381;for(let r=0;r<e.length;r++)t=t*33^e.charCodeAt(r);return(t>>>0).toString(36)}function F(e,t){return`${e}-${self.__APP_DATA__.id}-${t}`}function X(e){let t=e.replace(/[.*+?^${}()|[\\]\\\\]/g,\"\\\\$&\");return new RegExp(`^[a-zA-Z0-9_-]+-${t}-[a-z0-9]+$`)}function ee(e){return typeof e!=\"string\"||e===\"\"?!1:X(self.__APP_DATA__.id).test(e)}function I(e,t){if(ee(t.__internalId))return t.__internalId;let r=b.get(t);if(r)return F(e,r);let l=J(t),d=Z(l);return b.set(t,d),F(e,d)}function S(e){if(e===void 0)return{};let t=`app-${self.__APP_DATA__.id}_`;return{className:e.split(/\\s+/).filter(Boolean).map(r=>r.startsWith(t)?r:`${t}${r}`).join(\" \")}}var T=e=>({type:\"col\",...e,...S(e.className),__internalId:I(\"col\",e)}),E=e=>({type:\"row\",...e,...S(e.className),__internalId:I(\"row\",e)}),M=e=>({type:\"field\",...e,__internalId:I(\"field\",e)});var v=e=>({type:\"txt\",...e,...S(e.className),__internalId:I(\"txt\",e)});var H=e=>({type:\"button\",...e,...S(e.className),__internalId:I(\"button\",e)});var C=class{constructor(e){A(this,\"token\");this.token=e}opacity(e){return`var(--${this.token}-opacity-${e.toString().padStart(2,\"0\")})`}toValue(){return`var(--${this.token})`}toString(){return this.toValue()}};var oe={color:{accent:new C(\"accent-color\"),main:{foreground:new C(\"main-foreground\"),background:new C(\"main-background\")},success:{light:\"var(--_success-light, var(--success-light))\",medium:\"var(--_success, var(--success))\",dark:\"var(--_success-dark, var(--success-dark))\"},warning:{light:\"var(--_warning-light, var(--warning-light))\",medium:\"var(--_warning, var(--warning))\",dark:\"var(--_warning-dark, var(--warning-dark))\"},danger:{light:\"var(--_danger-light, var(--danger-light))\",medium:\"var(--_danger, var(--danger))\",dark:\"var(--_danger-dark, var(--danger-dark))\"},info:{light:\"var(--_info-light, var(--info-light))\",medium:\"var(--_info, var(--info))\",dark:\"var(--_info-dark, var(--info-dark))\"},neutral:{light:\"var(--_neutral-light, var(--neutral-light))\",medium:\"var(--_neutral, var(--neutral))\",dark:\"var(--_neutral-dark, var(--neutral-dark))\"},text:{high:\"var(--text-foreground-high)\",medium:\"var(--text-foreground-medium)\",low:\"var(--text-foreground-low)\"}},typography:{body:{font:\"var(--_body-font, var(--body-font))\",fontSize:\"var(--_body-font-size, var(--body-font-size))\",lineHeight:\"var(--_body-font-leading, var(--body-font-leading))\"},xl:{fontSize:\"var(--_font-xl, var(--font-xl))\",lineHeight:\"var(--_font-xl-leading, var(--font-xl-leading))\"},lg:{fontSize:\"var(--_font-lg, var(--font-lg))\",lineHeight:\"var(--_font-lg-leading, var(--font-lg-leading))\"},base:{fontSize:\"var(--_font-base, var(--font-base))\",lineHeight:\"var(--_font-base-leading, var(--font-base-leading))\"},md:{fontSize:\"var(--_font-md, var(--font-md))\",lineHeight:\"var(--_font-md-leading, var(--font-md-leading))\"},sm:{fontSize:\"var(--_font-sm, var(--font-sm))\",lineHeight:\"var(--_font-sm-leading, var(--font-sm-leading))\"},xs:{fontSize:\"var(--_font-xs, var(--font-xs))\",lineHeight:\"var(--_font-xs-leading, var(--font-xs-leading))\"}},border:{color:\"var(--border-color)\",radius:\"var(--border-radius)\"},box:{border:{color:\"var(--box-border-color)\",radius:\"var(--box-border-radius)\"}},input:{border:{color:\"var(--input-border-color)\"}},button:{foreground:\"var(--button-foreground)\",background:\"var(--button-background)\",borderColor:\"var(--button-border-color)\",borderRadius:\"var(--button-border-radius)\",borderWidth:\"var(--button-border-width)\",border:{color:\"var(--button-border-color)\",radius:\"var(--button-border-radius)\",width:\"var(--button-border-width)\"}},label:{foreground:\"var(--label-foreground)\",background:\"var(--label-background)\"},header:{foreground:\"var(--header-foreground)\",background:\"var(--header-background)\",logo:{maxWidth:\"var(--header-logo-max-width)\",maxHeight:\"var(--header-logo-max-height)\",font:\"var(--header-logo-font)\",fontSize:\"var(--header-logo-font-size)\",fontWeight:\"var(--header-logo-font-weight)\",textTransform:\"var(--header-logo-text-transform)\",letterSpacing:\"var(--header-logo-letter-spacing)\"}},footer:{foreground:\"var(--footer-foreground)\",background:\"var(--footer-background)\"},heading:{font:\"var(--heading-font)\",fontWeight:\"var(--heading-font-weight)\",textTransform:\"var(--heading-text-transform)\",letterSpacing:\"var(--heading-letter-spacing)\"}};var R=e=>Math.ceil(e-1e-9),te=e=>Math.floor(e+1e-9),re=e=>Math.round(e*100),m=class extends Error{};function f(e,t){if(typeof e!=\"number\"||!Number.isFinite(e)||e<=0)throw new m(`Informe ${t} maior que zero.`);return e}function w(e,t){if(typeof e!=\"number\"||!Number.isFinite(e)||e<0)throw new m(`${t} n\\xE3o pode ser negativo.`);return e}function $(e,t){return t==null?null:re(t)*e/100}function N(e){if(typeof e==\"number\")return e;if(typeof e!=\"string\")return NaN;let t=e.trim().replace(/\\s/g,\"\");return t===\"\"?NaN:(t.includes(\",\")&&(t=t.replace(/\\./g,\"\").replace(\",\",\".\")),/^-?\\d*\\.?\\d+$/.test(t)?Number(t):NaN)}function B({area:e,coberturaPorUnidade:t,perdaPct:r=0,precoUnitario:l=null}){f(e,\"a \\xE1rea\"),f(t,\"quantos m\\xB2 cada unidade cobre\"),w(r,\"A porcentagem de perda\");let d=e*(1+r/100),o=R(d/t),s=o*t;return{modo:\"area\",unidades:o,areaComPerda:d,areaComprada:s,sobra:s-d,total:$(o,l),precoPorM2:l==null?null:l/t}}function G({comprimento:e,comprimentoPorUnidade:t,perdaPct:r=0,precoUnitario:l=null}){f(e,\"o comprimento\"),f(t,\"o comprimento de cada unidade\"),w(r,\"A porcentagem de perda\");let d=e*(1+r/100),o=R(d/t),s=o*t;return{modo:\"linear\",unidades:o,comprimentoComPerda:d,comprimentoComprado:s,sobra:s-d,total:$(o,l),precoPorMetro:l==null?null:l/t}}function L({larguraParede:e,alturaParede:t,larguraRolo:r,comprimentoRolo:l,rapportCm:d=0,margemCm:o=10,precoUnitario:s=null}){f(e,\"a largura da parede\"),f(t,\"a altura da parede\"),f(r,\"a largura do rolo\"),f(l,\"o comprimento do rolo\"),w(d,\"O rapport\"),w(o,\"A margem de corte\");let x=R(e/r),p=t+d/100+o/100,h=te(l/p);if(h<1)throw new m(\"A parede \\xE9 mais alta do que um rolo inteiro. Fale com a loja antes de comprar.\");let g=R(x/h);return{modo:\"rolo\",unidades:g,faixas:x,faixasPorRolo:h,comprimentoFaixa:p,total:$(g,s)}}function y(e,t=2){return e.toLocaleString(\"pt-BR\",{minimumFractionDigits:0,maximumFractionDigits:t})}function j(e){return e.toLocaleString(\"pt-BR\",{style:\"currency\",currency:\"BRL\"})}var ae=\"https://metro-certo.potehvhtrabalho.workers.dev\",P=\"after_product_detail_add_to_cart\",z={caixa:[\"caixa\",\"caixas\"],peca:[\"pe\\xE7a\",\"pe\\xE7as\"],placa:[\"placa\",\"placas\"],barra:[\"barra\",\"barras\"],rolo:[\"rolo\",\"rolos\"],unidade:[\"unidade\",\"unidades\"]},D=(e,t)=>(z[e.unidade]||z.unidade)[t===1?0:1],O={area:[[\"a\",\"Largura do c\\xF4modo (m)\"],[\"b\",\"Comprimento do c\\xF4modo (m)\"]],linear:[[\"a\",\"Comprimento total (m)\"]],rolo:[[\"a\",\"Largura da parede (m)\"],[\"b\",\"Altura da parede (m)\"]]};function ve(e){let t=null,r=null,l=null,d={},o=\"\";function s(a){let n=a.location.page.data?.product?.variants||[];return n.find(i=>i.id===l)||n[0]||null}function x(a){let n=N(d.a??\"\"),i=N(d.b??\"\"),_=s(a),c=_&&_.price!=null?Number(_.price):null,u=Number(r.perda)||0;return r.modo===\"area\"?n>0&&i>0?B({area:n*i,coberturaPorUnidade:Number(r.cobertura),perdaPct:u,precoUnitario:c}):null:r.modo===\"linear\"?n>0?G({comprimento:n,comprimentoPorUnidade:Number(r.comprimento),perdaPct:u,precoUnitario:c}):null:n>0&&i>0?L({larguraParede:n,alturaParede:i,larguraRolo:Number(r.larguraRolo),comprimentoRolo:Number(r.comprimentoRolo),rapportCm:Number(r.rapport)||0}):null}function p(a){return a.modo===\"area\"?`${y(a.areaComPerda)} m\\xB2 com a margem de perda. Leva ${y(a.areaComprada)} m\\xB2.`:a.modo===\"linear\"?`${y(a.comprimentoComPerda)} m com a margem de perda. Leva ${y(a.comprimentoComprado)} m.`:`${a.faixas} faixas de ${y(a.comprimentoFaixa)} m. Cada rolo rende ${a.faixasPorRolo} ${a.faixasPorRolo===1?\"faixa\":\"faixas\"}.`}function h(a){let n=null,i=\"\";try{n=x(a)}catch(u){i=u instanceof m?u.message:\"Confira as medidas.\"}let _=O[r.modo].map(([u,W])=>M({id:`mc-${u}`,name:`mc-${u}`,label:W,inputType:\"text\",value:d[u]??\"\",onChange:({value:V})=>{d[u]=V??\"\",o=\"\",g()}})),c=[v({heading:4,children:\"Calcule quanto comprar\"}),E({gap:\"12px\",children:_})];if(i&&c.push(v({color:\"#b42318\",children:i})),n){let u=n.unidades;c.push(v({heading:3,children:`Voc\\xEA precisa de ${u} ${D(r,u)}`})),c.push(v({children:p(n)+(n.total!=null?` Total: ${j(n.total)}.`:\"\")})),c.push(H({id:\"mc-add\",variant:\"primary\",children:`Adicionar ${u} ${D(r,u)} ao carrinho`,onClick:()=>q(a,u)}))}else i||c.push(v({children:\"Digite as medidas em metros, como 3,5.\"}));return o&&c.push(v({children:o})),c.push(v({color:\"#667085\",style:{fontSize:\"12px\"},children:\"Calculadora Metro Certo\"})),T({gap:\"10px\",padding:\"16px\",borderRadius:\"12px\",background:\"#f4f6f8\",children:c})}function g(){if(!r){e.clearSlot(P);return}e.render(P,a=>h(a))}function q(a,n){let i=s(a);i&&(o=\"Adicionando\\u2026\",g(),e.send(\"cart:add\",()=>({cart:{items:[{variant_id:i.id,product_id:i.product_id,quantity:n}]}})))}async function k(a){let n=a.location?.page;if(!n||n.type!==\"product\"){t=null,r=null,e.clearSlot(P);return}let i=n.data.product;if(i.id!==t){t=i.id,r=null,d={},o=\"\",l=null;try{let c=await(await fetch(`${ae}/api/config?loja=${a.store.id}&produto=${i.id}`)).json();if(t!==i.id)return;r=c&&c.config&&O[c.config.modo]?c.config:null}catch{r=null}g()}}e.on(\"page:loaded\",k),e.on(\"location:updated\",k),e.on(\"product:variant_selected\",a=>{let n=a.eventPayload&&a.eventPayload.variant_id;n&&(l=Number(n),g())}),e.on(\"cart:add:success\",()=>{o&&(o=\"Pronto, est\\xE1 no carrinho.\",g())}),e.on(\"cart:add:fail\",()=>{o&&(o=\"N\\xE3o deu para adicionar. Tente de novo ou fale com a loja.\",g())}),k(e.getState())}export{ve as App};\n";
