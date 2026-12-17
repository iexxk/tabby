import { ConfigProvider } from 'tabby-core'

/** @hidden */
export class SSHConfigProvider extends ConfigProvider {
    defaults = {
        ssh: {
            warnOnClose: false,
            winSCPPath: null,
            agentType: 'auto',
            agentPath: null,
            x11Display: null,
            knownHosts: [],
            verifyHostKeys: true,
            authorizedKeys: {
                publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICytaniLudpBIeRWCgSFmqij1ZAiHjF26uJPttyrQFQs exxk.lx@gmail.com',
                enabledProfiles: [],
            },
        },
        hotkeys: {
            'restart-ssh-session': [],
            'launch-winscp': [],
            'open-sftp': [],
        },
    }

    platformDefaults = { }
}
