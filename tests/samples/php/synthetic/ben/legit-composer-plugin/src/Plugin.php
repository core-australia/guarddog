<?php
namespace Acme\Installer;
use Composer\Composer;
use Composer\IO\IOInterface;
use Composer\Plugin\PluginInterface;
class Plugin implements PluginInterface {
    public function activate(Composer $composer, IOInterface $io) {
        $composer->getInstallationManager()->addInstaller(new Installer($io, $composer));
        exec('git --version', $out);
    }
    public function deactivate(Composer $composer, IOInterface $io) {}
    public function uninstall(Composer $composer, IOInterface $io) {}
}
