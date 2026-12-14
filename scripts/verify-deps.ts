import fs from "node:fs";
import { parse } from "yaml";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface DepVerifyResult {
  ok: boolean;
  errors: string[];
  mcpUseVersion?: string;
}

const EXACT_SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export function verifyDependencies(rootDir: string): DepVerifyResult {
  const errors: string[] = [];
  const pkgPath = path.join(rootDir, "package.json");
  const lockPath = path.join(rootDir, "pnpm-lock.yaml");

  if (!fs.existsSync(pkgPath)) {
    return { ok: false, errors: ["package.json does not exist."] };
  }
  if (!fs.existsSync(lockPath)) {
    return { ok: false, errors: ["pnpm-lock.yaml does not exist."] };
  }

  const pkgJson = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };

  const allDeps = {
    ...(pkgJson.dependencies ?? {}),
    ...(pkgJson.devDependencies ?? {}),
  };

  for (const [name, versionSpec] of Object.entries(allDeps)) {
    if (!EXACT_SEMVER_REGEX.test(versionSpec)) {
      errors.push(
        `Dependency '${name}' uses non-pinned version specifier '${versionSpec}'. Exact semver is required.`
      );
    }
  }

  const expectedMcpUse = pkgJson.dependencies?.["mcp-use"];
  if (!expectedMcpUse) errors.push("package.json is missing required dependency 'mcp-use'.");

  // pnpm lockfile v9 records peer resolutions in parentheses after the version.
  // pnpm install --frozen-lockfile verifies the bytes against these integrity fields.
  try {
    const lock = parse(fs.readFileSync(lockPath, "utf8"));
    const root = lock?.importers?.["."];
    for (const section of ["dependencies", "devDependencies"] as const) {
      for (const [name, pin] of Object.entries(pkgJson[section] ?? {})) {
        const entry = root?.[section]?.[name];
        if (entry?.specifier !== pin || entry?.version?.split("(")[0] !== pin) {
          errors.push(`Lockfile importer mismatch for ${name}@${pin}.`);
        }
        if (!lock?.packages?.[`${name}@${pin}`]) {
          errors.push(`Missing lockfile package ${name}@${pin}.`);
        }
      }
    }
    for (const [name, pkg] of Object.entries(lock?.packages ?? {})) {
      const integrity = (pkg as { resolution?: { integrity?: string } })?.resolution?.integrity;
      if (!integrity || !/^sha512-[A-Za-z0-9+/]{86}==$/.test(integrity)) {
        errors.push(`Missing or invalid SHA-512 integrity field for ${name}.`);
      }
    }
  } catch {
    errors.push("Could not parse pnpm-lock.yaml.");
  }

  return {
    ok: errors.length === 0,
    errors,
    mcpUseVersion: expectedMcpUse,
  };
}

const isDirectRun =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) ===
    path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  const result = verifyDependencies(process.cwd());
  if (!result.ok) {
    console.error("[verify-deps] FAILED:");
    for (const err of result.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }
  console.log(
    `[verify-deps] PASSED (direct pins match lockfile importers and SHA-512 fields are present).`
  );
}
