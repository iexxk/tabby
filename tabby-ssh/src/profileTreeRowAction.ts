import { Injectable } from '@angular/core'
import { NotificationsService, PartialProfile, Profile, ProfileTreeRowAction, ProfileTreeRowActionProvider } from 'tabby-core'
import { errorMessage } from './authorizedKeys'
import { SSHAuthorizedKeysService, SSHAuthorizedKeysTarget } from './services/sshAuthorizedKeys.service'

/** @hidden */
@Injectable()
export class SSHKeyAccessRowActionProvider extends ProfileTreeRowActionProvider {
    constructor (
        private authorizedKeys: SSHAuthorizedKeysService,
        private notifications: NotificationsService,
    ) {
        super()
    }

    getAction (profile: PartialProfile<Profile>): ProfileTreeRowAction|null {
        const target = this.authorizedKeys.targetForProfile(profile)
        if (!target) {
            return null
        }
        const enabled = this.authorizedKeys.isEnabled(target.id)
        return {
            icon: enabled ? 'fas fa-toggle-on' : 'fas fa-toggle-off',
            cssClass: enabled ? 'text-success' : 'text-muted',
            title: enabled ? '公钥免密：已开启（点击关闭）' : '公钥免密：已关闭（点击开启）',
            click: () => this.toggle(target),
        }
    }

    private async toggle (target: SSHAuthorizedKeysTarget): Promise<void> {
        const enabled = !this.authorizedKeys.isEnabled(target.id)
        try {
            await this.authorizedKeys.setEnabled(target, enabled)
            this.notifications.notice(enabled ? `${target.name}：公钥已启用` : `${target.name}：公钥已禁用`)
        } catch (error) {
            this.notifications.error(`操作失败：${target.name}`, errorMessage(error))
        }
    }
}
