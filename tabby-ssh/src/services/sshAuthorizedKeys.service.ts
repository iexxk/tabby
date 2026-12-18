import { Injectable } from '@angular/core'
import { ConfigService, PartialProfile, Profile, ProfilesService } from 'tabby-core'
import { SSHProfile } from '../api'
import {
    buildDisableCommand,
    buildEnableCommand,
    DEFAULT_PRIVATE_KEY_PATH,
    errorMessage,
    isSuccessOutput,
    loadPublicKeyFile,
    ParsedPublicKey,
    resolveAuthorizedKeyPaths,
} from '../authorizedKeys'
import { SSHExecService } from './sshExec.service'

export interface SSHAuthorizedKeysTarget {
    id: string
    name: string
    description: string
    profile: PartialProfile<SSHProfile>
}

@Injectable({ providedIn: 'root' })
export class SSHAuthorizedKeysService {
    constructor (
        private config: ConfigService,
        private profilesService: ProfilesService,
        private exec: SSHExecService,
    ) { }

    getKeyPaths (): { privateKeyPath: string, publicKeyPath: string } {
        const configuredPath = String(this.config.store.ssh.authorizedKeys.privateKeyPath ?? '').trim() || DEFAULT_PRIVATE_KEY_PATH
        return resolveAuthorizedKeyPaths(configuredPath)
    }

    async getPublicKey (): Promise<string> {
        return (await this.getParsedPublicKey()).line
    }

    isEnabled (id: string): boolean {
        return this.enabledIds().includes(id)
    }

    targetForProfile (profile: PartialProfile<Profile>): SSHAuthorizedKeysTarget|null {
        if (profile.type !== 'ssh' || !profile.id || profile.isBuiltin || profile.isTemplate) {
            return null
        }
        const sshProfile = profile as PartialProfile<SSHProfile>
        const full = this.profilesService.getConfigProxyForProfile<SSHProfile>(sshProfile)
        const host = String(full.options.host ?? '').trim()
        if (!host) {
            return null
        }
        const user = full.options.user || 'root'
        const port = full.options.port ?? 22
        return {
            id: profile.id,
            name: profile.name || `${user}@${host}`,
            description: `${user}@${host}:${port}`,
            profile: sshProfile,
        }
    }

    async listTargets (): Promise<SSHAuthorizedKeysTarget[]> {
        const profiles = await this.profilesService.getProfiles({ includeBuiltin: false, clone: true })
        const targets: SSHAuthorizedKeysTarget[] = []
        for (const profile of profiles) {
            const target = this.targetForProfile(profile)
            if (target) {
                targets.push(target)
            }
        }
        return targets
    }

    async setEnabled (target: SSHAuthorizedKeysTarget, enabled: boolean): Promise<void> {
        const key = await this.getParsedPublicKey()
        const wasEnabled = this.isEnabled(target.id)
        if (wasEnabled === enabled) {
            return
        }
        this.setTargetEnabled(target.id, enabled)
        try {
            await this.config.save()
            const profile = this.profilesService.getConfigProxyForProfile<SSHProfile>(target.profile)
            const command = enabled ? buildEnableCommand(key) : buildDisableCommand(key)
            let result = await this.exec.exec(profile, command)
            if (!isSuccessOutput(result.stdout) && !result.stdout.trim() && !result.stderr.trim()) {
                result = await this.exec.exec(profile, command)
            }
            if (!isSuccessOutput(result.stdout)) {
                throw new Error(result.stderr.trim() || '服务器未确认操作完成')
            }
        } catch (error) {
            this.setTargetEnabled(target.id, wasEnabled)
            await this.config.save().catch(() => undefined)
            throw new Error(errorMessage(error))
        }
    }

    async sync (targets: SSHAuthorizedKeysTarget[]): Promise<Record<string, string>> {
        const previous = this.enabledIds()
        const errors: Record<string, string> = {}
        const checks = await Promise.all(targets.map(async target => {
            try {
                const profile = this.profilesService.getConfigProxyForProfile<SSHProfile>(target.profile)
                return { id: target.id, present: await this.exec.checkPublicKeyAccess(profile), error: null as string|null }
            } catch (error) {
                return { id: target.id, present: false, error: errorMessage(error) }
            }
        }))

        const enabled: string[] = []
        for (const check of checks) {
            if (check.error) {
                errors[check.id] = check.error
                if (previous.includes(check.id)) {
                    enabled.push(check.id)
                }
            } else if (check.present) {
                enabled.push(check.id)
            }
        }
        this.setEnabledIds(enabled)
        await this.config.save()
        return errors
    }

    private getParsedPublicKey (): Promise<ParsedPublicKey> {
        return loadPublicKeyFile(this.getKeyPaths().privateKeyPath)
    }

    private enabledIds (): string[] {
        const ids = this.config.store.ssh.authorizedKeys.enabledProfiles
        return Array.isArray(ids) ? ids : []
    }

    private setEnabledIds (ids: string[]): void {
        this.config.store.ssh.authorizedKeys.enabledProfiles = [...new Set(ids)]
    }

    private setTargetEnabled (id: string, enabled: boolean): void {
        const ids = this.enabledIds().filter(x => x !== id)
        if (enabled) {
            ids.push(id)
        }
        this.setEnabledIds(ids)
    }
}
