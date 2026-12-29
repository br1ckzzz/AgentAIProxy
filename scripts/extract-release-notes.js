#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const TG_URL = "https://t.me/lunemi_dns";

function parseArgs(argv) {
  const args = {
    tag: "",
    changelog: path.join(__dirname, "..", "CHANGELOG.md"),
    out: "",
  };
  for (let i = 2; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--tag" && argv[i + 1]) {
      args.tag = argv[++i];
    } else if (token === "--changelog" && argv[i + 1]) {
      args.changelog = argv[++i];
    } else if (token === "--out" && argv[i + 1]) {
      args.out = argv[++i];
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  if (!args.tag) {
    throw new Error("Missing required --tag <vX.Y.Z> argument");
  }
  return args;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractChangelogSection(markdown, versionCandidates) {
  const normalized = markdown.replace(/\r\n/g, "\n");
  for (const ver of versionCandidates) {
    const headerRe = new RegExp(
      `^## \\[${escapeRegExp(ver)}\\][^\\n]*$`,
      "m"
    );
    const match = headerRe.exec(normalized);
    if (!match) {
      continue;
    }
    const startIdx = match.index + match[0].length;
    const rest = normalized.slice(startIdx);
    const nextHeader = /^## \[/m.exec(rest);
    const body = (nextHeader ? rest.slice(0, nextHeader.index) : rest).trim();
    if (body.length > 0) {
      return { version: ver, body };
    }
  }
  return null;
}

function buildReleaseNotes(tag, changelogText) {
  const cleanTag = tag.trim();
  const fullVer = cleanTag.replace(/^v/i, "");
  const baseVer = fullVer.split("-")[0];
  const candidates = fullVer === baseVer ? [fullVer] : [fullVer, baseVer];

  const extracted = extractChangelogSection(changelogText, candidates);

  const lines = [];
  if (extracted) {
    lines.push(extracted.body);
  } else {
    lines.push(`Релиз **AgentAIProxy ${cleanTag}**.`);
    lines.push("");
    lines.push("Подробная история изменений доступна в файле `CHANGELOG.md`.");
  }

  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push("### Состав релиза (Windows x64 + Linux x64 / ARM64)");
  lines.push(`- \`AgentAIProxy-v${baseVer}-windows-x64.zip\` — портативная сборка для Windows 10/11 x64 (включает \`AgentAIProxy-Recovery.exe\`, сайдкары и расширение браузера).`);
  lines.push(`- \`AgentAIProxy-v${baseVer}-linux-x64.tar.gz\` — нативная сборка для Linux x86_64 (включает \`AgentAIProxy-Recovery\`, \`install.sh\`, \`restore-internet.sh\`, сайдкары и расширение браузера).`);
  lines.push(`- \`AgentAIProxy-v${baseVer}-linux-arm64.tar.gz\` — нативная сборка для Linux ARM64 / aarch64 (включает \`AgentAIProxy-Recovery\`, \`install.sh\`, \`restore-internet.sh\`, сайдкары и расширение браузера).`);
  lines.push(`- \`AgentAIProxy-v${baseVer}-browser-extension.zip\` — отдельный архив расширения для Chromium-браузеров.`);
  lines.push("- `SHA256SUMS.txt` — единый файл контрольных сумм SHA-256 для проверки и автообновления.");
  lines.push("");
  lines.push("### Telegram-канал и бесплатный DNS");
  lines.push(`Новости обновлений, обратная связь и бесплатный DNS: **[${TG_URL}](${TG_URL})**`);
  lines.push("");

  return lines.join("\n");
}

function main() {
  const args = parseArgs(process.argv);
  const changelogText = fs.readFileSync(args.changelog, "utf8");
  const notes = buildReleaseNotes(args.tag, changelogText);

  if (args.out) {
    fs.writeFileSync(args.out, notes, "utf8");
  } else {
    process.stdout.write(notes);
  }
}

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}

module.exports = { extractChangelogSection, buildReleaseNotes };
