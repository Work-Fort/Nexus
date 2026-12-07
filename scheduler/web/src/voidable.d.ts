// Voidable's elements are custom elements; Solid passes their attributes and properties
// through, so they are typed loosely here.
import "solid-js";

declare module "solid-js" {
  namespace JSX {
    interface IntrinsicElements {
      [name: `void-${string}`]: any;
    }
  }
}
