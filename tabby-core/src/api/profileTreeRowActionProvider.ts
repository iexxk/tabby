import { PartialProfile, Profile } from './profileProvider'

export interface ProfileTreeRowAction {
    icon: string
    cssClass?: string
    title?: string
    click?: () => void | Promise<void>
}

/**
 * Extend to add a status/action control to profile rows in the profile tree
 */
export abstract class ProfileTreeRowActionProvider {
    weight = 0

    abstract getAction (profile: PartialProfile<Profile>): ProfileTreeRowAction | null
}
