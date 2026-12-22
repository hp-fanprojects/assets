/* Criador Platinum Emerald do Hey!Pikachu, versao 0.54.9.
   Codigo proprio do Hey!Pikachu: confere os quatro arquivos do leitor por
   SHA-1 e aplica o arquivo de dados do projeto sobre os quatro jogos
   concatenados, tudo no navegador. Nada e enviado para servidor. */
(function (global) {
  "use strict";

  var BASE_DADOS = "https://raw.githubusercontent.com/hp-fanprojects/assets/main/tools/platinum-emerald/v0-54-9/";
  var SAIDA_BYTES = 33554432;
  var SAIDA_SHA1 = "68224e675a9007d3e4a6788de1ea61ef7eaed98c";
  var SAIDA_CRC32 = 0xeed61457;

  var JOGOS = [
    {
      id: "emerald", passo: 1, nome: "Seu Emerald", ext: ".gba", bytes: 16777216,
      codigo: "BPEE", codigoPos: 0xac,
      aceitos: { "f3ae088181bf583e55daf962a92bb46f4f1d07b7": { rotulo: "Pokémon Emerald Version (USA, Europe)", variante: "principal" } },
      procurar: "Pokémon Emerald Version (USA, Europe), de GBA"
    },
    {
      id: "firered", passo: 2, nome: "Seu FireRed", ext: ".gba", bytes: 16777216,
      codigo: "BPRE", codigoPos: 0xac,
      aceitos: {
        "41cb23d8dccc8ebd7c649cd8fbb58eeace6e2fdc": { rotulo: "Pokémon FireRed Version (USA) Rev. 0", variante: "rev0" },
        "dd5945db9b930750cb39d00c84da8571feebf417": { rotulo: "Pokémon FireRed Version (USA) Rev. 1", variante: "rev1" }
      },
      procurar: "Pokémon FireRed Version (USA) Rev. 0 ou Rev. 1, de GBA"
    },
    {
      id: "platinum", passo: 3, nome: "Seu Platinum", ext: ".nds", bytes: 134217728,
      codigo: "CPUE", codigoPos: 0x0c,
      aceitos: {
        "0862ec35b24de5c7e2dcb88c9eea0873110d755c": { rotulo: "Pokémon Platinum Version (USA) Rev. 1", variante: "us" },
        "c5072bf51a5ecc51ade99d3506c023f5bac3eeb3": { rotulo: "Pokémon Platinum Version (USA) Rev. 0", variante: "us" },
        "8d15cd443d4e83e20493c79d3f9dc408c4f51ae0": { rotulo: "Pokémon Platinum Version (Europe)", variante: "eu" }
      },
      procurar: "Pokémon Platinum Version (USA) Rev. 1, Platinum (Europe) ou Platinum (USA) Rev. 0, de NDS"
    },
    {
      id: "soulsilver", passo: 4, nome: "Seu SoulSilver", ext: ".nds", bytes: 134217728,
      codigo: "IPGE", codigoPos: 0x0c,
      aceitos: {
        "27a25c23aa1c0ecabe48a30a004b96c9dbc97730": { rotulo: "Pokémon SoulSilver Version (Europe)", variante: "eu" },
        "f8dc38ea20c17541a43b58c5e6d18c1732c7e582": { rotulo: "Pokémon SoulSilver Version (USA, Australia)", variante: "us" }
      },
      procurar: "Pokémon SoulSilver Version (Europe) ou SoulSilver (USA, Australia), de NDS"
    }
  ];

  function arquivoDeDados(escolhas) {
    var fr = escolhas.firered.variante, pt = escolhas.platinum.variante;
    if (fr === "rev1" && pt === "eu") return "dados-firered-rev1-platinum-eu.bps.gz";
    if (fr === "rev1") return "dados-firered-rev1.bps.gz";
    if (pt === "eu") return "dados-platinum-eu.bps.gz";
    return "dados-principal.bps.gz";
  }

  function hex(buffer) {
    var b = new Uint8Array(buffer), s = "";
    for (var i = 0; i < b.length; i++) s += ("0" + b[i].toString(16)).slice(-2);
    return s;
  }

  function sha1Hex(bytes) {
    return global.crypto.subtle.digest("SHA-1", bytes).then(hex);
  }

  var CRC_TABELA = null;
  function crc32(bytes) {
    if (!CRC_TABELA) {
      CRC_TABELA = new Int32Array(256);
      for (var n = 0; n < 256; n++) {
        var c = n;
        for (var k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        CRC_TABELA[n] = c;
      }
    }
    var crc = -1;
    for (var i = 0; i < bytes.length; i++) crc = CRC_TABELA[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    return (crc ^ -1) >>> 0;
  }

  function descomprimir(bytes, formato) {
    if (typeof DecompressionStream === "undefined") {
      return Promise.reject(new Error("Seu navegador é antigo demais para criar o jogo aqui. Tente um Chrome, Edge, Firefox ou Safari atualizado."));
    }
    var fluxo = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(formato));
    return new Response(fluxo).arrayBuffer().then(function (b) { return new Uint8Array(b); });
  }

  /* Le um .zip simples (sem senha) e devolve o arquivo de jogo de dentro. */
  function extrairDoZip(bytes, ext) {
    var vista = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    var fim = -1;
    for (var i = bytes.length - 22; i >= 0 && i >= bytes.length - 22 - 65536; i--) {
      if (vista.getUint32(i, true) === 0x06054b50) { fim = i; break; }
    }
    if (fim < 0) return Promise.reject(new Error("Esse .zip não foi reconhecido. Extraia o arquivo do jogo e escolha ele direto."));
    var total = vista.getUint16(fim + 10, true);
    var pos = vista.getUint32(fim + 16, true);
    var candidatos = [];
    for (var n = 0; n < total; n++) {
      if (vista.getUint32(pos, true) !== 0x02014b50) break;
      var metodo = vista.getUint16(pos + 10, true);
      var compBytes = vista.getUint32(pos + 20, true);
      var nomeLen = vista.getUint16(pos + 28, true);
      var extraLen = vista.getUint16(pos + 30, true);
      var comentLen = vista.getUint16(pos + 32, true);
      var localPos = vista.getUint32(pos + 42, true);
      var nome = new TextDecoder().decode(bytes.subarray(pos + 46, pos + 46 + nomeLen));
      if (nome.toLowerCase().slice(-ext.length) === ext && nome.indexOf("__MACOSX") !== 0) {
        candidatos.push({ nome: nome, metodo: metodo, compBytes: compBytes, localPos: localPos });
      }
      pos += 46 + nomeLen + extraLen + comentLen;
    }
    if (!candidatos.length) {
      return Promise.reject(new Error("Não achei nenhum arquivo " + ext + " dentro desse .zip. Confira o conteúdo e tente de novo."));
    }
    var c = candidatos[0];
    var lNomeLen = vista.getUint16(c.localPos + 26, true);
    var lExtraLen = vista.getUint16(c.localPos + 28, true);
    var inicio = c.localPos + 30 + lNomeLen + lExtraLen;
    var dados = bytes.subarray(inicio, inicio + c.compBytes);
    if (c.metodo === 0) return Promise.resolve(new Uint8Array(dados));
    if (c.metodo === 8) return descomprimir(dados, "deflate-raw");
    return Promise.reject(new Error("Esse .zip usa uma compressão que o navegador não abre. Extraia o arquivo do jogo e escolha ele direto."));
  }

  function codigoDoArquivo(bytes, jogo) {
    if (bytes.length < jogo.codigoPos + 4) return "";
    var s = "";
    for (var i = 0; i < 4; i++) s += String.fromCharCode(bytes[jogo.codigoPos + i]);
    return s;
  }

  /* Confere um arquivo escolhido para um passo. Devolve {bytes, rotulo, variante}. */
  function conferirArquivo(jogo, nomeArquivo, bytesBrutos) {
    var nome = (nomeArquivo || "").toLowerCase();
    var promessa = nome.slice(-4) === ".zip" ? extrairDoZip(bytesBrutos, jogo.ext) : Promise.resolve(bytesBrutos);
    return promessa.then(function (bytes) {
      if (bytes.length !== jogo.bytes) {
        throw new Error("Esse arquivo tem " + Math.round(bytes.length / 1048576) + " MB e o esperado são " +
          Math.round(jogo.bytes / 1048576) + " MB. Procure: " + jogo.procurar + ".");
      }
      return sha1Hex(bytes).then(function (sha1) {
        var aceito = jogo.aceitos[sha1];
        if (aceito) return { bytes: bytes, rotulo: aceito.rotulo, variante: aceito.variante, sha1: sha1 };
        if (codigoDoArquivo(bytes, jogo) === jogo.codigo) {
          throw new Error("Esse é o jogo certo, mas de outra revisão ou idioma, ou uma cópia modificada. Procure: " + jogo.procurar + ", sem modificações.");
        }
        throw new Error("Esse arquivo não é o jogo desse passo. Procure: " + jogo.procurar + ".");
      });
    });
  }

  /* Aplica um BPS cuja fonte e a concatenacao dos quatro jogos, sem montar
     os 302 MB numa copia so: as leituras caem direto em cada arquivo. */
  function aplicarBps(patch, fontes, aoProgresso) {
    if (patch.length < 16 || patch[0] !== 0x42 || patch[1] !== 0x50 || patch[2] !== 0x53 || patch[3] !== 0x31) {
      throw new Error("O arquivo de dados baixado não é válido. Recarregue a página e tente de novo.");
    }
    var pos = 4;
    function numero() {
      var valor = 0, desloc = 1;
      while (true) {
        var b = patch[pos++];
        valor += (b & 0x7f) * desloc;
        if (b & 0x80) break;
        desloc <<= 7;
        valor += desloc;
      }
      return valor;
    }
    function numeroComSinal() {
      var v = numero();
      return (v & 1) ? -(v >> 1) : (v >> 1);
    }
    var fonteBytes = numero();
    var saidaBytes = numero();
    var metaBytes = numero();
    pos += metaBytes;
    var inicios = [], total = 0;
    fontes.forEach(function (f) { inicios.push(total); total += f.length; });
    if (fonteBytes !== total) throw new Error("Os quatro arquivos não batem com o esperado. Confira cada passo e tente de novo.");
    if (saidaBytes !== SAIDA_BYTES) throw new Error("O arquivo de dados não é desta versão. Recarregue a página e tente de novo.");

    var saida = new Uint8Array(saidaBytes);
    var escrito = 0, fontePos = 0, saidaPos = 0;
    var fimAcoes = patch.length - 12;
    var ultimoAviso = 0;

    function copiarDaFonte(destino, origem, qtd) {
      var feito = 0;
      while (feito < qtd) {
        var atual = origem + feito, idx = fontes.length - 1;
        while (idx > 0 && inicios[idx] > atual) idx--;
        var dentro = atual - inicios[idx];
        var pedaco = Math.min(qtd - feito, fontes[idx].length - dentro);
        saida.set(fontes[idx].subarray(dentro, dentro + pedaco), destino + feito);
        feito += pedaco;
      }
    }

    while (pos < fimAcoes) {
      var acao = numero();
      var qtd = (acao >> 2) + 1;
      var tipo = acao & 3;
      if (tipo === 0) { /* SourceRead */
        copiarDaFonte(escrito, escrito, qtd);
        escrito += qtd;
      } else if (tipo === 1) { /* TargetRead */
        saida.set(patch.subarray(pos, pos + qtd), escrito);
        pos += qtd;
        escrito += qtd;
      } else if (tipo === 2) { /* SourceCopy */
        fontePos += numeroComSinal();
        copiarDaFonte(escrito, fontePos, qtd);
        fontePos += qtd;
        escrito += qtd;
      } else { /* TargetCopy */
        saidaPos += numeroComSinal();
        for (var i = 0; i < qtd; i++) saida[escrito + i] = saida[saidaPos + i];
        saidaPos += qtd;
        escrito += qtd;
      }
      if (aoProgresso && escrito - ultimoAviso > 4194304) {
        ultimoAviso = escrito;
        aoProgresso(escrito / saidaBytes);
      }
    }
    if (escrito !== saidaBytes) throw new Error("A criação parou no meio. Recarregue a página e tente de novo.");
    var vista = new DataView(patch.buffer, patch.byteOffset, patch.byteLength);
    var crcEsperado = vista.getUint32(patch.length - 8, true);
    if (crc32(saida) !== crcEsperado || crcEsperado !== SAIDA_CRC32) {
      throw new Error("O jogo criado não passou na conferência final. Confira se os quatro arquivos são os originais, sem modificações, e tente de novo.");
    }
    return saida;
  }

  function criarJogo(escolhas, aoProgresso) {
    var nomeDados = arquivoDeDados(escolhas);
    if (aoProgresso) aoProgresso("baixando");
    return fetch(BASE_DADOS + nomeDados).then(function (resposta) {
      if (!resposta.ok) throw new Error("Não consegui baixar o arquivo de dados do Hey!Pikachu. Confira sua conexão e tente de novo.");
      return resposta.arrayBuffer();
    }).then(function (buffer) {
      if (aoProgresso) aoProgresso("abrindo");
      return descomprimir(new Uint8Array(buffer), "gzip");
    }).then(function (patch) {
      if (aoProgresso) aoProgresso("criando");
      var fontes = JOGOS.map(function (j) { return escolhas[j.id].bytes; });
      /* Respira antes do trabalho pesado para a tela atualizar. */
      return new Promise(function (resolve) { setTimeout(resolve, 30); }).then(function () {
        var saida = aplicarBps(patch, fontes, function (fracao) {
          if (aoProgresso) aoProgresso("criando", fracao);
        });
        return sha1Hex(saida).then(function (sha1) {
          if (sha1 !== SAIDA_SHA1) {
            throw new Error("O jogo criado não passou na conferência final. Confira os quatro arquivos e tente de novo.");
          }
          return saida;
        });
      });
    });
  }

  var api = {
    JOGOS: JOGOS, arquivoDeDados: arquivoDeDados, conferirArquivo: conferirArquivo,
    aplicarBps: aplicarBps, criarJogo: criarJogo, crc32: crc32, sha1Hex: sha1Hex,
    extrairDoZip: extrairDoZip, BASE_DADOS: BASE_DADOS, SAIDA_SHA1: SAIDA_SHA1
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.HpPlatinumEmerald = api;

  /* ---------- Interface dentro do post ---------- */
  function montarInterface(raiz) {
    var escolhas = {};
    raiz.innerHTML = "";
    var estilo = document.createElement("style");
    estilo.textContent =
      ".hp-pe-grade{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(230px,100%),1fr));gap:10px;margin:12px 0}" +
      ".hp-pe-passo{padding:12px;border-radius:12px;background:rgba(255,255,255,.03);border:1px solid rgba(128,128,128,.3);line-height:1.45;font-size:14px}" +
      ".hp-pe-passo.hp-pe-ok{border-color:#43a047}" +
      ".hp-pe-passo.hp-pe-erro{border-color:#e53935}" +
      ".hp-pe-num{display:inline-block;width:22px;height:22px;line-height:22px;text-align:center;border-radius:50%;background:#e09711;color:#fff;font-weight:800;margin-right:6px}" +
      ".hp-pe-botao{display:inline-block;margin-top:8px;padding:8px 14px;border-radius:10px;border:1px solid rgba(128,128,128,.45);background:rgba(255,255,255,.05);color:inherit;font-weight:700;cursor:pointer;font-size:14px}" +
      ".hp-pe-status{margin-top:8px;font-size:13px}" +
      ".hp-pe-criar{display:block;width:100%;padding:14px;border:0;border-radius:12px;background:linear-gradient(120deg,#159957,#08784e);color:#fff;font-size:15px;font-weight:800;letter-spacing:.5px;cursor:pointer}" +
      ".hp-pe-criar:disabled{opacity:.45;cursor:default}" +
      ".hp-pe-aviso{margin-top:10px;text-align:center;font-size:14px;line-height:1.5}";
    raiz.appendChild(estilo);

    var grade = document.createElement("div");
    grade.className = "hp-pe-grade";
    raiz.appendChild(grade);

    var botaoCriar = document.createElement("button");
    botaoCriar.type = "button";
    botaoCriar.className = "hp-pe-criar";
    botaoCriar.textContent = "CRIAR O PLATINUM EMERALD";
    botaoCriar.disabled = true;
    raiz.appendChild(botaoCriar);

    var aviso = document.createElement("div");
    aviso.className = "hp-pe-aviso";
    aviso.textContent = "Escolha os seus quatro arquivos, em qualquer ordem. Vale o arquivo do jogo ou um .zip com ele dentro. Nada sai do seu computador.";
    raiz.appendChild(aviso);

    function atualizarBotao() {
      botaoCriar.disabled = !JOGOS.every(function (j) { return escolhas[j.id]; });
    }

    JOGOS.forEach(function (jogo) {
      var caixa = document.createElement("div");
      caixa.className = "hp-pe-passo";
      var titulo = document.createElement("div");
      var num = document.createElement("span");
      num.className = "hp-pe-num";
      num.textContent = jogo.passo;
      titulo.appendChild(num);
      var forte = document.createElement("b");
      forte.textContent = jogo.nome;
      titulo.appendChild(forte);
      caixa.appendChild(titulo);
      var dica = document.createElement("div");
      dica.textContent = jogo.procurar + ".";
      caixa.appendChild(dica);
      var entrada = document.createElement("input");
      entrada.type = "file";
      entrada.accept = jogo.ext + ",.zip";
      entrada.style.display = "none";
      caixa.appendChild(entrada);
      var botao = document.createElement("button");
      botao.type = "button";
      botao.className = "hp-pe-botao";
      botao.textContent = "Escolher arquivo";
      caixa.appendChild(botao);
      var status = document.createElement("div");
      status.className = "hp-pe-status";
      caixa.appendChild(status);
      grade.appendChild(caixa);

      function receber(arquivo) {
        if (!arquivo) return;
        status.textContent = "Conferindo...";
        caixa.className = "hp-pe-passo";
        arquivo.arrayBuffer().then(function (buffer) {
          return conferirArquivo(jogo, arquivo.name, new Uint8Array(buffer));
        }).then(function (resultado) {
          escolhas[jogo.id] = resultado;
          caixa.className = "hp-pe-passo hp-pe-ok";
          status.textContent = "✅ " + resultado.rotulo;
          atualizarBotao();
        }).catch(function (erro) {
          delete escolhas[jogo.id];
          caixa.className = "hp-pe-passo hp-pe-erro";
          status.textContent = "❌ " + erro.message;
          atualizarBotao();
        });
      }
      botao.addEventListener("click", function () { entrada.click(); });
      entrada.addEventListener("change", function () { receber(entrada.files[0]); });
      caixa.addEventListener("dragover", function (e) { e.preventDefault(); });
      caixa.addEventListener("drop", function (e) {
        e.preventDefault();
        receber(e.dataTransfer.files[0]);
      });
    });

    botaoCriar.addEventListener("click", function () {
      botaoCriar.disabled = true;
      aviso.textContent = "Preparando...";
      criarJogo(escolhas, function (etapa, fracao) {
        if (etapa === "baixando") aviso.textContent = "Baixando o arquivo de dados do Hey!Pikachu, cerca de 17 MB...";
        else if (etapa === "abrindo") aviso.textContent = "Abrindo o arquivo de dados...";
        else if (etapa === "criando") aviso.textContent = "Criando o seu jogo no seu navegador" + (fracao ? ", " + Math.round(fracao * 100) + "%" : "") + "...";
      }).then(function (saida) {
        var url = URL.createObjectURL(new Blob([saida], { type: "application/octet-stream" }));
        var link = document.createElement("a");
        link.href = url;
        link.download = "platinum_emerald.gba";
        document.body.appendChild(link);
        link.click();
        link.remove();
        aviso.textContent = "✅ Pronto! O platinum_emerald.gba de 32 MB foi criado e conferido. Abra no flashcart, no GBA de verdade ou em emulador como mGBA, VBA-M 2.x e Delta.";
        botaoCriar.disabled = false;
      }).catch(function (erro) {
        aviso.textContent = "❌ " + erro.message;
        botaoCriar.disabled = false;
      });
    });
  }

  if (typeof document !== "undefined") {
    var iniciar = function () {
      var raiz = document.getElementById("hp-pe-criador");
      if (raiz && !raiz.getAttribute("data-hp-pe-pronto")) {
        raiz.setAttribute("data-hp-pe-pronto", "1");
        montarInterface(raiz);
      }
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", iniciar);
    else iniciar();
  }
})(typeof window !== "undefined" ? window : globalThis);
