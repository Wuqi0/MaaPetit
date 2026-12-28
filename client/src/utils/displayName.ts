export const APP_DISPLAY_NAME = 'DeskHelper';

/**
 * Map legacy upstream display names to the local application name.
 * Keep this in the UI layer so interface.json remains loadable by MaaFramework.
 */
export function toDisplayName(value: string): string {
  return value
    .replace(/MaaPetit|MXU/g, APP_DISPLAY_NAME)
    .replace(/MaaFramework/g, 'Core Runtime');
}
