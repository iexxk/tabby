import { Injectable } from '@angular/core'
import { SettingsTabProvider } from 'tabby-settings'

import { SSHSettingsTabComponent } from './components/sshSettingsTab.component'
import { SSHKeyAccessSettingsTabComponent } from './components/sshKeyAccessSettingsTab.component'

/** @hidden */
@Injectable()
export class SSHSettingsTabProvider extends SettingsTabProvider {
    id = 'ssh'
    icon = 'globe'
    title = 'SSH'

    getComponentType (): any {
        return SSHSettingsTabComponent
    }
}

/** @hidden */
@Injectable()
export class SSHKeyAccessSettingsTabProvider extends SettingsTabProvider {
    id = 'ssh-key-access'
    icon = 'key'
    title = 'SSH 公钥免密'

    getComponentType (): any {
        return SSHKeyAccessSettingsTabComponent
    }
}
