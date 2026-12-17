// Voidable's elements are custom elements; Solid passes their attributes and properties
// through, so they are typed loosely here.
import "@solidjs/web";

declare module "@solidjs/web" {
  namespace JSX {
    interface IntrinsicElements {
      [name: `void-${string}`]: any;
    }
  }
}
