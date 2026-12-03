const $ = (id) => document.getElementById(id);
let encryptedPayload = "";
let qrInstance = null;

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    $("encrypt-panel").classList.toggle("hidden", tab.dataset.tab !== "encrypt");
    $("decrypt-panel").classList.toggle("hidden", tab.dataset.tab !== "decrypt");
  });
});

function setStatus(id, message, kind = "") {
  const el = $(id);
  el.textContent = message;
  el.className = `status ${kind}`;
}
function toBase64Url(bytes) {
  let binary = "";
  bytes.forEach((b) => binary += String.fromCharCode(b));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_");
}
function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}
async function deriveAesKey(password, salt) {
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256"},
    material, {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]
  );
}
async function encryptMessage(message, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt);
  const ciphertextAndTag = new Uint8Array(await crypto.subtle.encrypt(
    {name: "AES-GCM", iv: nonce, tagLength: 128},
    key, new TextEncoder().encode(message)
  ));
  return `ENC1$${toBase64Url(salt)}$${toBase64Url(nonce)}$${toBase64Url(ciphertextAndTag)}`;
}
async function decryptMessage(payload, password) {
  if (!payload.startsWith("ENC1$")) throw new Error("This is not a QR Secret encrypted message.");
  const parts = payload.split("$");
  if (parts.length !== 4) throw new Error("The encrypted data format is invalid.");
  const salt = fromBase64Url(parts[1]);
  const nonce = fromBase64Url(parts[2]);
  const ciphertextAndTag = fromBase64Url(parts[3]);
  if (salt.length !== 16 || nonce.length !== 12) throw new Error("The QR data is invalid.");
  const key = await deriveAesKey(password, salt);
  const plaintext = await crypto.subtle.decrypt(
    {name: "AES-GCM", iv: nonce, tagLength: 128}, key, ciphertextAndTag
  );
  return new TextDecoder().decode(plaintext);
}

$("create-btn").addEventListener("click", async () => {
  const message = $("message").value;
  const password = $("password").value;
  const confirm = $("confirm-password").value;
  $("qr-result").classList.add("hidden");
  if (!message.trim() || !password) return setStatus("encrypt-status", "Enter a message and password.", "error");
  if (password !== confirm) return setStatus("encrypt-status", "The passwords do not match.", "error");
  if (password.length < 12) return setStatus("encrypt-status", "Use at least 12 characters for this demo; a longer random password is better.", "error");
  if (!window.crypto?.subtle || !window.isSecureContext) return setStatus("encrypt-status", "Secure browser context required. Use HTTPS or localhost.", "error");
  const button = $("create-btn");
  button.disabled = true; button.textContent = "Encrypting…";
  try {
    encryptedPayload = await encryptMessage(message, password);
    $("qrcode").innerHTML = "";
    qrInstance = new QRCode($("qrcode"), {text: encryptedPayload, width: 220, height: 220, correctLevel: QRCode.CorrectLevel.M});
    $("qr-result").classList.remove("hidden");
    setStatus("encrypt-status", "Encrypted successfully on this device.", "success");
  } catch (e) {
    setStatus("encrypt-status", "Could not create QR: " + e.message, "error");
  } finally {
    button.disabled = false; button.innerHTML = 'Generate encrypted QR <span>→</span>';
  }
});

$("download-btn").addEventListener("click", () => {
  const img = $("qrcode").querySelector("img");
  const canvas = $("qrcode").querySelector("canvas");
  const url = img?.src || canvas?.toDataURL("image/png");
  if (!url) return;
  const a = document.createElement("a");
  a.href = url; a.download = "qr-secret.png"; a.click();
});

async function readQrFile(file) {
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width; canvas.height = bitmap.height;
  const ctx = canvas.getContext("2d", {willReadFrequently: true});
  ctx.drawImage(bitmap, 0, 0);
  const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const result = jsQR(image.data, image.width, image.height);
  if (!result) throw new Error("No readable QR code found in that image.");
  return result.data;
}
$("qr-file").addEventListener("change", async (event) => {
  $("message-result").classList.add("hidden");
  const file = event.target.files[0];
  if (!file) return;
  try {
    encryptedPayload = await readQrFile(file);
    if (!encryptedPayload.startsWith("ENC1$")) throw new Error("This QR does not appear to be a QR Secret encrypted message.");
    setStatus("scan-status", "QR image read successfully. Enter the password below.", "success");
  } catch (e) {
    encryptedPayload = "";
    setStatus("scan-status", e.message, "error");
  }
});
$("decrypt-btn").addEventListener("click", async () => {
  const password = $("decrypt-password").value;
  $("message-result").classList.add("hidden");
  if (!encryptedPayload) return setStatus("scan-status", "Choose a valid encrypted QR image first.", "error");
  if (!password) return setStatus("scan-status", "Enter the password.", "error");
  const button = $("decrypt-btn");
  button.disabled = true; button.textContent = "Decrypting…";
  try {
    const message = await decryptMessage(encryptedPayload, password);
    $("decrypted-message").textContent = message;
    $("message-result").classList.remove("hidden");
    setStatus("scan-status", "Message decrypted successfully.", "success");
  } catch (e) {
    setStatus("scan-status", "Decryption failed. Check the password or QR image.", "error");
  } finally {
    button.disabled = false; button.innerHTML = 'Decrypt message <span>→</span>';
  }
});
