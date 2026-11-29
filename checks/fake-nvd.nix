# Fixtures of the vulnerability scanner tests: a fictional NVD mirror and a
# `hello` derivation for vulnix to match.
#
# The scanned package is built inside the VM: vulnix needs the deriver of
# every path, and the test VM's store database has none for the system
# closure (registered from closureInfo), so `scanSystem` cannot run there.
{ pkgs }:

rec {
  helloVersion = "2.12.1";

  # nix-build it in the VM (busybox must be in the VM's store). `patches`:
  # vulnix takes the CVEs named in patch file names as fixed.
  mkTarget =
    patches:
    pkgs.writeText "vuln-target.nix" ''
      derivation {
        name = "hello-${helloVersion}";
        system = "${pkgs.stdenv.hostPlatform.system}";
        builder = "''${builtins.storePath "${pkgs.busybox}"}/bin/sh";
        args = [ "-c" "echo fictional > $out" ];
        patches = "${patches}";
      }
    '';
  target = mkTarget "";
  buildTarget = "mkdir -p /var/lib/vuln-target && nix-build ${target} -o /var/lib/vuln-target/result";
  targetPath = "/var/lib/vuln-target/result";

  # A second copy of the same package (as from a second nixpkgs instance)
  # with a patch for CVE-2099-0003.
  patchedTarget = mkTarget "hello-CVE-2099-0003.patch";
  buildPatchedTarget = "mkdir -p /var/lib/vuln-target && nix-build ${patchedTarget} -o /var/lib/vuln-target/patched";
  patchedTargetPath = "/var/lib/vuln-target/patched";

  cve = id: score: description: {
    cve = {
      inherit id;
      descriptions = [
        {
          lang = "en";
          value = description;
        }
      ];
      configurations = [
        {
          nodes = [
            {
              cpeMatch = [
                {
                  vulnerable = true;
                  criteria = "cpe:2.3:a:gnu:hello:${helloVersion}:*:*:*:*:*:*:*";
                }
              ];
            }
          ];
        }
      ];
      metrics.cvssMetricV31 = [ { cvssData.baseScore = score; } ];
    };
  };

  feed = pkgs.writeText "nvdcve.json" (
    builtins.toJSON {
      format = "NVD_CVE";
      version = "2.0";
      vulnerabilities = [
        (cve "CVE-2099-0001" 9.8 "Fictional \"greeting\" overflow |\n in hello (security.nix tests)")
        (cve "CVE-2099-0002" 5.0 "Fictional vulnerability for the security.nix tests")
        (cve "CVE-2099-0003" 7.5 "Fictional flaw fixed by a patch in one copy")
      ];
    }
  );
  # vulnix fetches the feeds of the last six years (VM clock): serve a wide
  # range, all with the same content.
  mirror = pkgs.runCommandLocal "fake-nvd-mirror" { } ''
    mkdir $out
    for y in $(seq 2020 2045) modified; do
      gzip -c ${feed} > $out/nvdcve-2.0-$y.json.gz
    done
  '';
  mirrorUrl = "http://127.0.0.1:8000/";

  # NixOS configuration serving it on loopback.
  node = {
    environment.systemPackages = [ pkgs.busybox ];
    systemd.services.fake-nvd = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8000 --bind 127.0.0.1 --directory ${mirror}";
    };
  };
}
