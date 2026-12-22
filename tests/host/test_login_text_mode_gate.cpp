// The sign-in gate and the kernel console, in text mode.
//
// Text mode paints the kernel console, which holds what the session typed and
// read. Two people must not see it there:
//   - whoever stands at a locked machine. The text gate only appends its
//     prompt to that console, and painted 