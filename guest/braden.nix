{ pkgs, ... }:
{
  services.openssh.settings.AllowUsers = [ "braden" ];

  users.groups.braden = { };

  users.users.braden = {
    isNormalUser = true;
    home = "/home/braden";
    homeMode = "700";
    createHome = true;
    group = "braden";
    extraGroups = [ "wheel" ];
    shell = pkgs.zsh;
    openssh.authorizedKeys.keys = [
      "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLadgHiwyx6HZM77xo5iRhX3hn+Dhpdgc9ldJ+HMDn3NlCdKUiGKomFBd+cda6bLfM7QE0wQfH0RD+LzIHy11KFtTJOgX+9pZCZULWOHbuLS1afAVpDhI4BDOi/RGb229w==" # personal
    ];
  };
}
