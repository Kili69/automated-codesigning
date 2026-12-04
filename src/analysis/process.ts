/**
 * Deliberately do not inherit process.env: scanners inspect untrusted source.
 * Azure identity endpoints/tokens must not be exposed through a scanner subprocess.
 */
export function scannerEnvironment(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of ["PATH", "Path", "SystemRoot", "WINDIR", "HOME", "USERPROFILE", "PSModulePath", "TEMP", "TMP", "LANG"]) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  return env;
}
