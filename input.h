/* input.h - synthetic mouse and keyboard events (mouse, click, drag, key, type) */

#ifndef INPUT_H
#define INPUT_H

/* modifier bits as in EventRecord.modifiers */
#define IN_CMD   0x0100
#define IN_SHIFT 0x0200
#define IN_OPT   0x0800
#define IN_CTRL  0x1000

/* building a script: clear, add steps, start. Steps run from a Time
   Manager task, so a press is always released even when the front
   application tracks the mouse and SevenTTYd gets no time. */
void input_clear(void);
int  input_move(short h, short v, short ms);       /* 0 ok, -1 full */
int  input_button(int down, unsigned short mods, short ms);
int  input_key(unsigned char ch, unsigned char vkey, unsigned short mods, short ms);
int  input_start(void);                            /* 0 ok, -1 busy, -2 no timer */
int  input_running(void);
void input_finish(void);       /* after the script: remove the timer task */
void input_shutdown(void);     /* at quit: stop, release the button, remove the task */

/* the current position and button state */
void input_where(short* h, short* v, int* down);

/* a key name ("return", "cmd-q", "a") to char code, key code and modifiers.
   Returns 0, or -1 for an unknown name. */
int input_parse_key(const char* spec, unsigned char* ch, unsigned char* vkey, unsigned short* mods);
/* one character of text (ASCII as on a US keyboard) */
void input_char_key(unsigned char c, unsigned char* vkey, unsigned short* mods);
/* a modifier name (cmd, shift, opt, option, alt, ctrl, control), 0 if none */
unsigned short input_mod_bit(const char* name);

#endif
