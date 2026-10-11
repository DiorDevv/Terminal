// Two-factor login helpers (see backend/internal/auth/twofactor.go).

/** The recovery codes as a text file to keep. */
export function formatRecoveryCodes(codes: string[], now: Date = new Date()): string {
  return [
    "Squid Admin: ikki bosqichli kirish uchun zaxira kodlar",
    `Olingan: ${now.toISOString().slice(0, 10)}`,
    "Har bir kod bir marta ishlaydi. Telefon yo'qolganda kod o'rniga kiriting.",
    "",
    ...codes,
    "",
  ].join("\n");
}

/** Saves text as a file in the browser. */
export function downloadText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** What the login page shows for an error of the second step. */
export function secondStepError(code: string | undefined, status: number | undefined): { message: string; restart: boolean } {
  if (status === 429) return { message: "Juda ko'p urinish. Bir necha daqiqadan keyin qayta urinib ko'ring.", restart: false };
  if (code === "challenge_invalid") return { message: "Vaqt tugadi yoki noto'g'ri kod ko'p kiritildi. Parolni qayta kiriting.", restart: true };
  return { message: "Kod noto'g'ri. Ilovadagi yangi kodni yoki zaxira kodni kiriting.", restart: false };
}
