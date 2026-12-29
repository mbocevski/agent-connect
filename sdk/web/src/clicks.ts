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
  /** Whether it was a further click of a double click. */
  #again = false;
  /** The key that was pressed last: where it went down, when it was heard last,
   * and whether it is held so long that the browser repeats it. */
  #key: { on: EventTarget | null; at: number; held: boolean } = { on: null, at: -Infinity, held: false };

  readonly #pressed = (event: Event) => {
    if (!event.isTrusted) return;
    const held = (event as KeyboardEvent).repeat;
    // The focus may have moved since it went down.
    this.#key = { on: held ? this.#key.on : origin(event), at: event.timeStamp, held };
  };
  // Space clicks as it is let go, once, however long it was held.
  readonly #released = (event: Event) => {
    if (event.isTrusted) this.#key = { ...this.#key, at: event.timeStamp, held: false };
  };
  readonly #clicked = (event: Event) => {
    if (!event.isTrusted) return;
    const { on, at, held } = this.#key;
    const byKey = (event as MouseEvent).detail === 0 && event.timeStamp - at < KEY_MS;
    if (byKey && (held || on !== origin(event))) return;
    this.#at = event.timeStamp;
    this.#again = (event as MouseEvent).detail > 1;
  };

  /** Before the page's own handlers: on the window, on the way down. */
  listen(): void {
    globalThis.addEventListener?.("keydown", this.#pressed, true);
    globalThis.addEventListener?.("keyup", this.#released, true);
    globalThis.addEventListener?.("click", this.#clicked, true);
  }

  close(): void {
    globalThis.removeEventListener?.("keydown", this.#pressed, true);
    globalThis.removeEventListener?.("keyup", this.#released, true);
    globalThis.removeEventListener?.("click", this.#clicked, true);
  }

  /** Uses up the last click: a recent one, after `since` (`performance.now()`).
   * One click answers one call. With `single`, a further click of a double click
   * is none. */
  take(since = -Infinity, single = false): void {
    // The types say that each browser has it. An old one doesn't.
    const recent = (navigator as { userActivation?: UserActivation }).userActivation?.isActive === true;
    const clicked = this.#at > since && !(single && this.#again);
    this.#at = -Infinity;
    if (!recent || !clicked) throw refusal("needs_click");
  }
}
