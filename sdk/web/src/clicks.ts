// Whether the person clicked, for the calls that only a person may make.
//
// It stops an application's mistake, or an agent's code that calls by itself.
// It doesn't stop a script that waits for any click of the person.
import { refusal } from "./errors.js";

// Enter in a text field makes the browser click the form's button. That click
// has `detail` 0, as each one from a key, and comes this soon after the key, even
// if the page is busy meanwhile.
const KEY_MS = 1000;

// The element itself, also inside an open shadow root.
const origin = (event: Event): EventTarget | null => event.composedPath()[0] ?? event.target;

export class Clicks {
  /** When the last click was that nobody used yet. */
  #at = -Infinity;
  #key: { at: number; on: EventTarget | null } = { at: -Infinity, on: null };

  readonly #pressed = (event: Event) => {
    if (event.isTrusted) this.#key = { at: event.timeStamp, on: origin(event) };
  };
  readonly #clicked = (event: Event) => {
    if (!event.isTrusted) return;
    const elsewhere = this.#key.on !== origin(event) && event.timeStamp - this.#key.at < KEY_MS;
    if ((event as MouseEvent).detail === 0 && elsewhere) return;
    this.#at = event.timeStamp;
  };

  /** Before the page's own handlers: on the window, on the way down. */
  listen(): void {
    globalThis.addEventListener?.("keydown", this.#pressed, true);
    globalThis.addEventListener?.("click", this.#clicked, true);
  }

  close(): void {
    globalThis.removeEventListener?.("keydown", this.#pressed, true);
    globalThis.removeEventListener?.("click", this.#clicked, true);
  }

  /** Uses up the last click: a recent one, after `since` (`performance.now()`).
   * One click answers one call. */
  take(since = -Infinity): void {
    // The types say that each browser has it. An old one doesn't.
    const recent = (navigator as { userActivation?: UserActivation }).userActivation?.isActive === true;
    const clicked = this.#at > since;
    this.#at = -Infinity;
    if (!recent || !clicked) throw refusal("needs_click");
  }
}
