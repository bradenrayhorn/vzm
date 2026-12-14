{ config, lib, pkgs, ... }:
{
  options.vzm.secretMounts.user = lib.mkOption {
    type = lib.types.str;
    default = "braden";
    description = "Guest user allowed to read secret mounts and own their home-directory links.";
  };

  config.systemd.services.vzm-secret-mounts = {
    description = "Install the vzm boot secret mounts";
    wantedBy = [ "multi-user.target" ];
    requiredBy = [ "sshd.service" ];
    before = [ "sshd.service" "multi-user.target" ];
    after = [ "vzm-mounts.service" ];
    unitConfig.ConditionKernelCommandLine = "vzm.secrets=1";
    restartIfChanged = false;
    path = with pkgs; [ coreutils socat util-linux ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      TimeoutStartSec = "75s";
      LimitCORE = 0;
      UMask = "0077";
      ExecStart = "${pkgs.bash}/bin/bash ${./secret-mounts.sh} ${lib.escapeShellArg config.vzm.secretMounts.user}";
    };
  };
}
