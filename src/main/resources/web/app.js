// Walks the audience through one real run of the Java code, one step at a time.
// An element with data-from / data-to is shown while the current step is in that range.

const STEPS = [
  {
    title: "Kurbanın bir gizli anahtarı var",
    text: "s'yi yalnızca kurban bilir. Public key ise s'den hesaplanır ve herkese açıktır.",
    seconds: 6,
  },
  {
    title: "Kurban ilk mesajı imzalar",
    text: "Rastgele bir k seçer. İmzanın iki parçası var: rozet r'den, el yazısı sig'den çizildi.",
    seconds: 8,
  },
  {
    title: "İkinci mesajda aynı k'yi kullanır",
    text: "El yazısı değişti ama rozet aynı kaldı. Hata tam burada.",
    seconds: 8,
  },
  {
    title: "Saldırgan rozetleri üst üste koyar",
    text: "r yalnızca k'den hesaplanır. İki imzada r aynıysa k da tekrar kullanılmıştır.",
    seconds: 8,
  },
  {
    title: "İki imzanın formülünü yazar",
    text: "hash, r ve sig herkese açık. Bilinmeyen yalnızca k ve s: iki denklem, iki bilinmeyen.",
    seconds: 8,
  },
  {
    title: "Önce bölmeden kurtulur",
    text: "İki taraf k ile çarpılınca sağdaki bölme kalkar, k sol tarafa geçer.",
    seconds: 8,
  },
  {
    title: "Denklemleri birbirinden çıkarır",
    text: "r · s iki denklemde de aynı olduğu için sıfırlanır. Geriye tek bilinmeyen kalır: k.",
    seconds: 8,
  },
  {
    title: "k'yi yalnız bırakır",
    text: "Ortak çarpan k parantez dışına çıkar, sonra iki taraf parantezdeki farka bölünür.",
    seconds: 10,
  },
  {
    title: "Sayıları yerine koyar ve k'yi bulur",
    text: "Dört değer de herkese açık transaction'lardan geliyor. Hesap mod n yapılır.",
    seconds: 9,
  },
  {
    title: "Aynı yolla s'yi yalnız bırakır",
    text: "İlk denkleme döner. k artık bilindiği için geriye tek bilinmeyen kalır: s.",
    seconds: 10,
  },
  {
    title: "Sayıları yerine koyar ve s'yi bulur",
    text: "Kurbanın gizli anahtarı artık saldırganın elinde.",
    seconds: 9,
  },
  {
    title: "Bulduğu anahtarı kontrol eder",
    text: "s'yi G ile çarpınca kurbanın public key'i çıkıyor, yani anahtar doğru.",
    seconds: 7,
  },
  {
    title: "Saldırgan artık kurban adına imza atabilir",
    text: "Kurban bu mesajı hiç görmedi, ama imza onun public key'i ile doğrulanıyor.",
    seconds: 9,
  },
];

const BUG_NOTES = {
  manual: "Hata: k, döngünün dışında yalnızca bir kez üretiliyor.",
  library: "Hata: nonce üreteci her imzada aynı k'yi veriyor.",
};

/*
 * The attacker's algebra, one line per transformation.
 * `from` names the lines a new line is made of: matching symbols fly from there to their new place.
 * In a formula, #x is the shortened value of x, ##x the full value, and [ ... ] is the part that cancels out.
 */
const DERIVATIONS = {
  "derive-difference": [
    { id: "f1", step: 5, delay: 0, left: "sig1", right: "( hash1 + r · s ) / k", note: "Birinci imza" },
    { id: "f2", step: 5, delay: 1, left: "sig2", right: "( hash2 + r · s ) / k", note: "İkinci imza. r<sub>1</sub> = r<sub>2</sub> olduğu için ikisinde de r yazıyor" },
    { id: "m1", step: 6, delay: 0, from: ["f1"], left: "sig1 · k", right: "hash1 [ + r · s ]", note: "İki tarafı k ile çarp", gap: true },
    { id: "m2", step: 6, delay: 1.8, from: ["f2"], left: "sig2 · k", right: "hash2 [ + r · s ]", note: "İkinci denklemde de aynısı" },
    { id: "d", step: 7, delay: 1.2, noteDelay: 0, from: ["m1", "m2"], left: "sig1 · k − sig2 · k", right: "hash1 − hash2", note: "Birinciden ikinciyi çıkar: r · s − r · s = 0", rule: true },
  ],
  "derive-k": [
    { id: "k0", step: 8, delay: 0, from: ["d"], left: "sig1 · k − sig2 · k", right: "hash1 − hash2", note: "Çıkarmanın sonucu" },
    { id: "k1", step: 8, delay: 1.8, from: ["k0"], left: "( sig1 − sig2 ) · k", right: "hash1 − hash2", note: "Ortak çarpan k'yi parantez dışına al" },
    { id: "k2", step: 8, delay: 3.8, from: ["k1"], left: "k", top: "hash1 − hash2", bottom: "sig1 − sig2", note: "İki tarafı (sig<sub>1</sub> − sig<sub>2</sub>) ile böl" },
    { id: "k3", step: 9, delay: 0, from: ["k2"], left: "k", top: "#hash1 − #hash2", bottom: "#sig1 − #sig2", note: "Sembollerin yerine gerçek değerler" },
    { id: "k4", step: 9, delay: 1.8, from: ["k3"], left: "k", right: "##k", note: "Kurbanın nonce'u" },
  ],
  "derive-s": [
    { id: "s0", step: 10, delay: 0, from: ["m1"], left: "sig1 · k", right: "hash1 + r · s", note: "Birinci denklem, k artık biliniyor" },
    { id: "s1", step: 10, delay: 1.8, from: ["s0"], left: "sig1 · k − hash1", right: "r · s", note: "İki taraftan hash<sub>1</sub> çıkar" },
    { id: "s2", step: 10, delay: 3.8, from: ["s1"], left: "s", top: "sig1 · k − hash1", bottom: "r", note: "İki tarafı r ile böl" },
    { id: "s3", step: 11, delay: 0, from: ["s2"], left: "s", top: "#sig1 · #k − #hash1", bottom: "#r", note: "Sembollerin yerine gerçek değerler" },
    { id: "s4", step: 11, delay: 1.8, from: ["s3"], left: "s", right: "##s", note: "Kurbanın gizli anahtarı" },
  ],
};
const ALL_LINES = Object.values(DERIVATIONS).flat();
const CANCEL_STEP = ALL_LINES.find((line) => line.rule).step;
const FLIGHT_SECONDS = 1.1;

const $ = (selector) => document.querySelector(selector);

let step = 0;
let playTimer = null;

/* ---------- Drawing: the same number always gives the same picture ---------- */

const pad = (hex) => hex.padStart(64, "0");
const bytesOf = (hex) => pad(hex).match(/../g).map((pair) => parseInt(pair, 16));
const shorten = (hex) => `${pad(hex).slice(0, 8)}…${pad(hex).slice(-8)}`;

/** A banknote-style rosette whose shape is taken from the bytes of r. */
function rosette(hex) {
  const bytes = bytesOf(hex);
  const layers = [
    { radius: 92, depth: 20, strands: 5 },
    { radius: 62, depth: 20, strands: 5 },
    { radius: 32, depth: 18, strands: 4 },
  ];
  let paths = "";
  layers.forEach((layer, index) => {
    const [a, b, c, d] = bytes.slice(index * 4, index * 4 + 4);
    const petals = 5 + (a % 12);
    const ripple = petals * (2 + (b % 2));
    const rippleSize = 0.15 + (c / 255) * 0.5;
    const turn = (d / 255) * Math.PI * 2;
    for (let strand = 0; strand < layer.strands; strand++) {
      const shift = (strand / layer.strands) * Math.PI * 2;
      const points = [];
      for (let i = 0; i <= 360; i++) {
        const angle = (i / 360) * Math.PI * 2;
        const wave = Math.sin(petals * angle + shift + turn)
          + rippleSize * Math.sin(ripple * angle - shift);
        const radius = layer.radius - layer.depth / 2 + (wave * layer.depth) / 2.6;
        points.push(`${(radius * Math.cos(angle)).toFixed(1)} ${(radius * Math.sin(angle)).toFixed(1)}`);
      }
      const delay = (index * 0.25 + strand * 0.06).toFixed(2);
      paths += `<path pathLength="1" style="--p:${delay}s" d="M${points.join("L")}Z"/>`;
    }
  });
  return `<svg class="rosette" viewBox="-110 -110 220 220" aria-hidden="true">${paths}</svg>`;
}

/** A handwritten-looking signature whose loops are taken from the bytes of sig. */
function scribble(hex) {
  const bytes = bytesOf(hex);
  const loops = 9;
  const points = [];
  for (let i = 0; i <= loops * 28; i++) {
    const t = i / 28;
    const loop = Math.min(Math.floor(t), loops - 1);
    const inLoop = t - loop;
    const heightOf = (n) => (n === 0 ? 34 : 5 + (bytes[n] / 255) ** 2 * 30);
    const widthOf = (n) => 5 + (bytes[n + 10] / 255) * 9;
    const height = heightOf(loop) * (1 - inLoop) + heightOf(Math.min(loop + 1, loops)) * inLoop;
    const width = widthOf(loop) * (1 - inLoop) + widthOf(Math.min(loop + 1, loops)) * inLoop;
    const angle = t * Math.PI * 2;
    const y = 52 - height * (1 - Math.cos(angle)) * 0.62 + ((bytes[20] % 9) - 4) * (t / loops);
    const x = 16 + t * 22 - width * Math.sin(angle) + (52 - y) * 0.35;
    points.push(`${x.toFixed(1)} ${y.toFixed(1)}`);
  }
  return `<svg class="scribble" viewBox="0 0 250 70" aria-hidden="true"><path pathLength="1" d="M${points.join("L")}"/></svg>`;
}

/* ---------- Filling the page with the numbers of one run ---------- */

function fillCheque(element, { index, message, hash, r, sig }) {
  const sub = index ? `<sub>${index}</sub>` : "";
  element.innerHTML = `
    <p class="message"></p>
    <div class="words">
      <dl>
        ${hash ? `<div><dt>hash${sub}</dt><dd class="hex">${shorten(hash)}</dd></div>` : ""}
        <div class="var-r"><dt>r${sub}</dt><dd class="hex">${shorten(r)}</dd></div>
        <div><dt>sig${sub}</dt><dd class="hex">${shorten(sig)}</dd></div>
      </dl>
      ${scribble(sig)}
    </div>
    ${rosette(r)}`;
  element.querySelector(".message").textContent = message;
}

/** Adds one transaction to the public list. usedIn says in which steps the attacker works with each field. */
function fillLogEntry(element, { title, message, hash, r, sig, usedIn = {} }) {
  const row = (name, value) => `
    <div class="field-${name}" data-use="${usedIn[name] ?? ""}"><dt>${name}</dt><dd class="hex">${pad(value)}</dd></div>`;
  element.innerHTML = `
    <h3>${title}</h3>
    <p class="entry-message"></p>
    <dl class="fields">${hash ? row("hash", hash) : ""}${row("r", r)}${row("sig", sig)}</dl>`;
  element.querySelector(".entry-message").textContent = message;
}

function formula(text, values) {
  let html = "";
  let previous = "(";
  for (const word of text.split(" ")) {
    const symbol = word.replace(/^#+/, "");
    const tone = /^[krs]$/.test(symbol) ? ` var-${symbol}` : "";
    if (previous !== "(" && previous !== "[" && word !== ")" && word !== "]") html += " ";
    if (word === "[") html += '<span class="cancel">';
    else if (word === "]") html += `<i data-from="${CANCEL_STEP}" style="--d:.5s"></i></span>`;
    else if (word.startsWith("##")) html += `<span class="symbol hex one-line${tone}" data-symbol="${symbol}">${pad(values[symbol])}</span>`;
    else if (word.startsWith("#")) html += `<span class="symbol hex${tone}" data-symbol="${symbol}">${pad(values[symbol]).slice(0, 4)}…${pad(values[symbol]).slice(-4)}</span>`;
    else if (/^\w+$/.test(word)) html += `<span class="symbol${tone}" data-symbol="${symbol}">${word.replace(/\d$/, "<sub>$&</sub>")}</span>`;
    else html += word;
    previous = word;
  }
  return html;
}

function fillDerivations(values) {
  for (const [sceneId, lines] of Object.entries(DERIVATIONS)) {
    $(`#${sceneId}`).innerHTML = `<div class="lines">${lines.map((line) => {
      const right = line.top
        ? `<span class="frac"><span>${formula(line.top, values)}</span><span>${formula(line.bottom, values)}</span></span> <small>mod n</small>`
        : formula(line.right, values);
      // A line made from earlier ones appears when its symbols land.
      const appearsAt = line.delay + (line.from ? FLIGHT_SECONDS : 0);
      const when = (seconds) => `data-from="${line.step}" style="--d:${seconds}s"`;
      return `
        ${line.rule ? `<div class="rule" ${when(line.delay - 0.3)}></div>` : ""}
        <div class="line${line.gap ? " gap" : ""}" id="line-${line.id}">
          <p class="equation" ${when(appearsAt)}><span>${formula(line.left, values)}</span><span>=</span><span>${right}</span></p>
          <p class="why" ${when(line.noteDelay ?? line.delay)}>${line.note}</p>
        </div>`;
    }).join("")}</div>`;
  }
}

function fillPage({ first, second, attack }, victim) {
  const numbers = {
    s: first.s,
    k: first.k,
    publicKey: first.publicKeyX,
    r1: first.r,
    r2: second.r,
    foundS: attack.s,
    foundK: attack.k,
  };
  document.querySelectorAll("[data-hex]").forEach((element) => {
    element.textContent = pad(numbers[element.dataset.hex]);
  });
  fillDerivations({
    hash1: first.z, hash2: second.z, sig1: first.sig, sig2: second.sig, r: first.r, k: attack.k, s: attack.s,
  });
  $("#bug-note").textContent = BUG_NOTES[victim];

  fillCheque($("#cheque-1"), { index: 1, hash: first.z, ...first });
  fillCheque($("#cheque-2"), { index: 2, hash: second.z, ...second });
  fillCheque($("#cheque-forged"), { message: attack.forgedMessage, hash: attack.forgedHash, r: attack.forgedR, sig: attack.forgedSig });
  fillLogEntry($("#log-1"), {
    title: "Transaction 1", hash: first.z, ...first,
    usedIn: { hash: "9 11", r: "4 11", sig: "9 11" },
  });
  fillLogEntry($("#log-2"), {
    title: "Transaction 2", hash: second.z, ...second,
    usedIn: { hash: "9", r: "4", sig: "9" },
  });
  fillLogEntry($("#log-forged"), {
    title: "Saldırganın sahte transaction'ı",
    message: attack.forgedMessage, hash: attack.forgedHash, r: attack.forgedR, sig: attack.forgedSig,
  });
  $("#overlay-1").innerHTML = rosette(first.r);
  $("#overlay-2").innerHTML = rosette(second.r);

  $("#key-verdict").textContent = attack.publicKeyMatches
    ? "İkisi aynı, yani bulunan anahtar doğru"
    : "İkisi farklı, anahtar bulunamadı";
  $("#stamp").textContent = attack.forgedValid ? "İmza geçerli" : "İmza geçersiz";
  $("#forge-note").textContent = attack.forgedValid
    ? "Doğrulayan taraf bu imzayı kurbanın attığı bir imzadan ayırt edemez."
    : "Sahte imza doğrulamadan geçmedi.";
}

/* ---------- Moving between steps ---------- */

const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");

/** Moves copies of the symbols from the old lines to where they end up in the new line. */
function flySymbols(line) {
  const bench = $(".bench");
  const origin = bench.getBoundingClientRect();
  const sources = line.from.flatMap((id) => [...document.querySelectorAll(`#line-${id} .symbol`)]);
  const targets = [...document.querySelectorAll(`#line-${line.id} .symbol`)];
  const used = {};
  for (const source of sources) {
    const name = source.dataset.symbol;
    const matches = targets.filter((target) => target.dataset.symbol === name);
    if (matches.length === 0) continue;
    // Two k's that become one both fly to that one.
    used[name] = (used[name] ?? -1) + 1;
    const target = matches[Math.min(used[name], matches.length - 1)];

    const start = source.getBoundingClientRect();
    const end = target.getBoundingClientRect();
    const ghost = source.cloneNode(true);
    ghost.classList.add("ghost");
    ghost.style.left = `${start.left - origin.left}px`;
    ghost.style.top = `${start.top - origin.top}px`;
    ghost.style.fontSize = getComputedStyle(source).fontSize;
    bench.append(ghost);
    const dx = end.left + end.width / 2 - start.left - start.width / 2;
    const dy = end.top + end.height / 2 - start.top - start.height / 2;
    ghost.animate([
      { transform: "none", opacity: 0 },
      { transform: "none", opacity: 1, offset: 0.15 },
      { transform: `translate(${dx}px, ${dy}px)`, opacity: 1, offset: 0.85 },
      { transform: `translate(${dx}px, ${dy}px)`, opacity: 0 },
    ], {
      delay: line.delay * 1000 + 200,
      duration: (FLIGHT_SECONDS + 0.1) * 1000,
      easing: "ease-in-out",
      fill: "both",
    }).onfinish = () => ghost.remove();
  }
}

function showStep(next) {
  // Only a single step forward plays its delays; going back or jumping shows the result at once.
  const forward = next === step + 1;
  step = next;
  document.body.dataset.phase = step <= 3 ? "victim" : "attack";
  // Parents come before their children here, so a child can check whether its parent is shown.
  document.querySelectorAll("[data-from]").forEach((element) => {
    const from = Number(element.dataset.from);
    const to = Number(element.dataset.to ?? STEPS.length);
    const parent = element.parentElement.closest("[data-from]");
    const parentShown = !parent || parent.classList.contains("on");
    element.classList.toggle("on", parentShown && step >= from && step <= to);
    element.classList.toggle("timed", forward && from === step);
  });
  document.querySelectorAll(".ghost").forEach((ghost) => ghost.remove());
  const newLines = ALL_LINES.filter((line) => line.step === step);
  const inUse = newLines.flatMap((line) => [line.id, ...(line.from ?? [])]);
  for (const line of ALL_LINES) {
    document.getElementById(`line-${line.id}`)?.classList.toggle("past", !inUse.includes(line.id));
  }
  if (forward && !reducedMotion.matches) newLines.filter((line) => line.from).forEach(flySymbols);
  document.querySelectorAll("[data-use]").forEach((element) => {
    element.classList.toggle("used", element.dataset.use.split(" ").includes(String(step)));
  });
  document.querySelectorAll("#steps button").forEach((button, index) => {
    button.classList.toggle("done", index + 1 <= step);
    if (index + 1 === step) button.setAttribute("aria-current", "step");
    else button.removeAttribute("aria-current");
  });
  $("#prev").disabled = step <= 1;
  $("#next").disabled = step < 1 || step >= STEPS.length;
  if (step >= 1) setCaption(STEPS[step - 1].title, STEPS[step - 1].text);
}

function setCaption(title, text) {
  $("#caption-title").textContent = title;
  $("#caption-text").textContent = text;
}

function goTo(next) {
  if (step >= 1 && next >= 1 && next <= STEPS.length) showStep(next);
}

function stopPlaying() {
  clearTimeout(playTimer);
  playTimer = null;
  $("#play").textContent = "Otomatik oynat";
}

function scheduleNext() {
  playTimer = setTimeout(() => {
    goTo(step + 1);
    if (step >= STEPS.length) stopPlaying();
    else scheduleNext();
  }, STEPS[step - 1].seconds * 1000);
}

function togglePlaying() {
  if (playTimer) {
    stopPlaying();
    return;
  }
  if (step < 1) return;
  if (step === STEPS.length) showStep(1);
  $("#play").textContent = "Duraklat";
  scheduleNext();
}

function moveByHand(next) {
  stopPlaying();
  goTo(next);
}

/** Asks the Java side for a new key, two new signatures and a new attack. */
let latestRun = 0;
async function startRun() {
  const thisRun = ++latestRun;
  const victim = $("input[name=victim]:checked").value;
  stopPlaying();
  showStep(0);
  setCaption("Yeni anahtar hazırlanıyor", "");
  try {
    const response = await fetch(`/api/run?victim=${victim}`, { method: "POST" });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error);
    if (thisRun !== latestRun) return;
    fillPage(body, victim);
    document.body.getBoundingClientRect(); // lets the new drawings start from their hidden state
    showStep(1);
  } catch (error) {
    if (thisRun !== latestRun) return;
    console.error(error);
    setCaption("Java sunucusundan sonuç alınamadı",
      "Terminalde ./gradlew run komutunun çalıştığını kontrol et, sonra “Yeni anahtarla baştan” düğmesine bas.");
  }
}

STEPS.forEach((item, index) => {
  const li = document.createElement("li");
  const button = document.createElement("button");
  button.type = "button";
  button.title = item.title;
  button.setAttribute("aria-label", `Adım ${index + 1}: ${item.title}`);
  button.addEventListener("click", () => moveByHand(index + 1));
  li.append(button);
  $("#steps").append(li);
});

$("#next").addEventListener("click", () => moveByHand(step + 1));
$("#prev").addEventListener("click", () => moveByHand(step - 1));
$("#play").addEventListener("click", togglePlaying);
$("#restart").addEventListener("click", startRun);
document.querySelectorAll("input[name=victim]").forEach((input) => {
  input.addEventListener("change", () => {
    input.blur(); // otherwise the arrow keys would keep switching the victim
    startRun();
  });
});

// Presentation remotes send PageDown / PageUp.
document.addEventListener("keydown", (event) => {
  if (event.metaKey || event.ctrlKey || event.altKey || event.target.matches("input")) return;
  const onButton = event.target.matches("button");
  if (event.key === "ArrowRight" || event.key === "PageDown" || (event.key === " " && !onButton)) {
    event.preventDefault();
    moveByHand(step + 1);
  } else if (event.key === "ArrowLeft" || event.key === "PageUp") {
    event.preventDefault();
    moveByHand(step - 1);
  }
});

startRun();
