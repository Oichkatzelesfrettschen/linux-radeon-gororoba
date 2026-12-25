// SPDX-License-Identifier: MIT
/*
 * Runs the fence wait functions of radeon_fence.c on the host.
 *
 * The runner extracts the functions named below into fence_wait_source.inc.
 * This file supplies a single-threaded model of the kernel interfaces that
 * they call. It leaves out that a repeated reservation wait may test the fence
 * and signal it. schedule_timeout() stands for the other tasks: each call takes
 * the next scripted event, and a wait without a further event sleeps forever.
 */
#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t u64;
typedef struct { long v; } atomic_t;
typedef struct { u64 v; } atomic64_t;
#define atomic64_read_acquire(p) ((p)->v)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, y) ((x) = (y))
#define container_of(p, type, member) \
	((type *)((char *)(p) - offsetof(type, member)))
#define __always_unused __attribute__((unused))

#define EIO 5
#define EBUSY 16
#define EDEADLK 35
#define ESHUTDOWN 108
#define EHOSTDOWN 112
#define ERESTARTSYS 512
#define TASK_RUNNING 0
#define TASK_INTERRUPTIBLE 1
#define TASK_UNINTERRUPTIBLE 2
#define DMA_FENCE_FLAG_SIGNALED_BIT 0
#define DMA_FENCE_FLAG_ENABLE_SIGNAL_BIT 1

struct task_struct { int woken; };
struct list { struct list *prev, *next; };
typedef struct wait_queue_entry {
	unsigned int flags;
	void *private;
	int (*func)(struct wait_queue_entry *wait, unsigned int mode, int flags,
		    void *key);
	struct list entry;
} wait_queue_entry_t;
struct wait_queue_head { int lock; struct list head; };

struct dma_fence;
struct dma_fence_cb {
	struct list node;
	void (*func)(struct dma_fence *fence, struct dma_fence_cb *cb);
};
struct dma_fence {
	unsigned long flags;
	int error, refs;
	struct list cbs;
};

struct radeon_fence_driver { atomic64_t last_seq; bool delayed_irq; };
struct radeon_device {
	struct wait_queue_head fence_queue;
	struct radeon_fence_driver fence_drv[1];
	bool needs_reset;
	int parked, irq_refs;
	u64 hw_seq;
};
struct radeon_fence {
	struct dma_fence base;
	struct radeon_device *rdev;
	u64 seq;
	unsigned int ring;
	bool irq_ref_held;
	wait_queue_entry_t fence_wake;
};

static struct task_struct task_a, task_b, *current = &task_a;
static bool signal_is_pending;
static int task_state;
static jmp_buf asleep;

static void list_init(struct list *l) { l->prev = l->next = l; }
static void list_add_tail(struct list *n, struct list *h)
{
	n->prev = h->prev; n->next = h; h->prev->next = n; h->prev = n;
}
static void list_del_init(struct list *n)
{
	n->prev->next = n->next; n->next->prev = n->prev; list_init(n);
}

#define spin_lock_irqsave(l, f) do { (f) = 0; ++*(l); } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(f); --*(l); } while (0)
#define set_current_state(s) (task_state = (s))
#define __set_current_state(s) (task_state = (s))
#define signal_pending(t) (signal_is_pending)
#define test_bit(b, w) ((*(w) >> (b)) & 1)

static struct radeon_fence *to_radeon_fence(struct dma_fence *f)
{
	return container_of(f, struct radeon_fence, base);
}
static void dma_fence_get(struct dma_fence *f) { f->refs++; }
static void dma_fence_put(struct dma_fence *f) { f->refs--; }
static void dma_fence_set_error(struct dma_fence *f, int e) { f->error = e; }
static void dma_fence_signal_locked(struct dma_fence *f)
{
	if (test_bit(DMA_FENCE_FLAG_SIGNALED_BIT, &f->flags))
		return;
	f->flags |= 1UL << DMA_FENCE_FLAG_SIGNALED_BIT;
	while (f->cbs.next != &f->cbs) {
		struct dma_fence_cb *cb =
			container_of(f->cbs.next, struct dma_fence_cb, node);

		list_del_init(&cb->node);
		cb->func(f, cb);
	}
}
static void wake_up_process(struct task_struct *t) { t->woken++; }

static void __add_wait_queue(struct wait_queue_head *q, wait_queue_entry_t *w)
{
	list_add_tail(&w->entry, &q->head);
}
static void __remove_wait_queue(struct wait_queue_head *q, wait_queue_entry_t *w)
{
	(void)q;
	list_del_init(&w->entry);
}
static void wake_up_all_locked(struct wait_queue_head *q)
{
	struct list *l, *n;

	for (l = q->head.next; l != &q->head; l = n) {
		wait_queue_entry_t *w = container_of(l, wait_queue_entry_t, entry);

		n = l->next;
		w->func(w, 0, 0, NULL);
	}
}

static int radeon_fence_rs4xx_terminal_error(struct radeon_device *rdev)
{
	return rdev->parked ? -EIO : 0;
}
static int radeon_fence_rs4xx_state_error(struct radeon_device *rdev)
{
	return rdev->parked ? -EIO : 0;
}
static bool radeon_rs4xx_hardware_target(struct radeon_device *rdev)
{
	(void)rdev;
	return true;
}
static int radeon_rs4xx_hardware_access_begin(struct radeon_device *rdev)
{
	return rdev->parked ? -EIO : 0;
}
static void radeon_rs4xx_hardware_access_end(struct radeon_device *rdev)
{
	(void)rdev;
}
static int radeon_device_trylock_hardware(struct radeon_device *rdev)
{
	return radeon_rs4xx_hardware_access_begin(rdev);
}
static void radeon_device_unlock_hardware(struct radeon_device *rdev)
{
	(void)rdev;
}
static void radeon_irq_kms_sw_irq_get(struct radeon_device *rdev, int ring)
{
	(void)ring;
	rdev->irq_refs++;
}
static bool radeon_irq_kms_sw_irq_get_delayed(struct radeon_device *rdev, int ring)
{
	(void)ring;
	rdev->irq_refs++;
	return true;
}
static void radeon_irq_kms_sw_irq_put(struct radeon_device *rdev, int ring)
{
	(void)ring;
	rdev->irq_refs--;
}
static void radeon_fence_schedule_check(struct radeon_device *rdev, int ring)
{
	(void)rdev;
	(void)ring;
}
static bool radeon_fence_activity(struct radeon_device *rdev, int ring)
{
	if (rdev->parked || rdev->hw_seq <= rdev->fence_drv[ring].last_seq.v)
		return false;
	rdev->fence_drv[ring].last_seq.v = rdev->hw_seq;
	return true;
}

static bool radeon_fence_enable_signaling(struct dma_fence *f);
static int dma_fence_add_callback(struct dma_fence *f, struct dma_fence_cb *cb,
				  void (*func)(struct dma_fence *,
					       struct dma_fence_cb *))
{
	list_init(&cb->node);
	if (test_bit(DMA_FENCE_FLAG_SIGNALED_BIT, &f->flags))
		return -1;
	/* The kernel enables signaling once in the life of a fence. */
	if (!test_bit(DMA_FENCE_FLAG_ENABLE_SIGNAL_BIT, &f->flags)) {
		f->flags |= 1UL << DMA_FENCE_FLAG_ENABLE_SIGNAL_BIT;
		if (!radeon_fence_enable_signaling(f)) {
			dma_fence_signal_locked(f);
			return -1;
		}
	}
	cb->func = func;
	list_add_tail(&cb->node, &f->cbs);
	return 0;
}
static bool dma_fence_remove_callback(struct dma_fence *f, struct dma_fence_cb *cb)
{
	bool queued = cb->node.next != &cb->node;

	(void)f;
	list_del_init(&cb->node);
	return queued;
}

static signed long schedule_timeout(signed long t);

#include "fence_wait_source.inc"

/* Scripted events. */
enum event { END, OTHER_WAITS, SIGNAL, TIMEOUT, NEEDS_RESET, GPU_DONE, PARK };
static const enum event *script;
static struct radeon_device dev;
static struct radeon_fence fence;
static struct radeon_wait_cb other;

static signed long schedule_timeout(signed long t)
{
	for (;;) {
		switch (*script) {
		case END:
			longjmp(asleep, 1);
		case OTHER_WAITS:
			script++;
			other.task = &task_b;
			dma_fence_add_callback(&fence.base, &other.base,
					       radeon_fence_wait_cb);
			continue;
		case SIGNAL:
			script++;
			signal_is_pending = true;
			return t - 1;
		case TIMEOUT:
			script++;
			return 0;
		case NEEDS_RESET:
			script++;
			dev.needs_reset = true;
			return t - 1;
		case GPU_DONE:
			script++;
			dev.hw_seq = fence.seq;
			if (radeon_fence_activity(&dev, 0))
				wake_up_all_locked(&dev.fence_queue);
			break;
		case PARK:
			script++;
			dev.parked = 1;
			wake_up_all_locked(&dev.fence_queue);
			break;
		}
		if (current->woken)
			return t - 1;
	}
}

static void reset(const enum event *s)
{
	memset(&dev, 0, sizeof(dev));
	memset(&fence, 0, sizeof(fence));
	memset(&other, 0, sizeof(other));
	list_init(&dev.fence_queue.head);
	list_init(&fence.base.cbs);
	list_init(&fence.fence_wake.entry);
	list_init(&other.base.node);
	fence.base.refs = 1;
	fence.rdev = &dev;
	fence.seq = 5;
	task_a.woken = task_b.woken = 0;
	signal_is_pending = false;
	script = s;
}

/* Events that arrive after the first wait returned. */
static void run_rest(void)
{
	while (*script != END) {
		enum event e = *script++;

		if (e == GPU_DONE) {
			dev.hw_seq = fence.seq;
			if (radeon_fence_activity(&dev, 0))
				wake_up_all_locked(&dev.fence_queue);
		} else if (e == PARK) {
			dev.parked = 1;
			wake_up_all_locked(&dev.fence_queue);
		}
	}
}

static int failures;
static void check(const char *name, bool held, const char *detail)
{
	printf("%s: %s%s%s\n", held ? "PASS" : "FAIL", name,
	       held ? "" : ": ", held ? "" : detail);
	failures += !held;
}
static bool balanced(void)
{
	return dev.irq_refs == 0 && fence.base.refs == 1 &&
	       dev.fence_queue.head.next == &dev.fence_queue.head &&
	       !dev.fence_queue.lock;
}

int main(void)
{
	static const enum event interrupted[] = { OTHER_WAITS, SIGNAL, GPU_DONE, END };
	static const enum event timed_out[] = { OTHER_WAITS, TIMEOUT, GPU_DONE, END };
	static const enum event parked[] = { OTHER_WAITS, SIGNAL, PARK, END };
	static const enum event reset_due[] = { OTHER_WAITS, NEEDS_RESET, GPU_DONE, END };
	static const enum event alone[] = { GPU_DONE, END };
	static const enum event left[] = { SIGNAL, GPU_DONE, END };
	static const enum event both[] = { OTHER_WAITS, GPU_DONE, END };
	static const enum event again[] = { SIGNAL, GPU_DONE, END };
	signed long r;

	reset(interrupted);
	r = radeon_fence_default_wait(&fence.base, true, 100);
	run_rest();
	check("an interrupted wait keeps the wake-up of the other waiter",
	      r == -ERESTARTSYS && task_b.woken == 1, "the other waiter sleeps forever");
	check("the completed fence releases its references after an interrupted wait",
	      balanced(), "a reference or queue entry remains");

	reset(timed_out);
	r = radeon_fence_default_wait(&fence.base, false, 100);
	run_rest();
	check("an expired wait keeps the wake-up of the other waiter",
	      r == 0 && task_b.woken == 1, "the other waiter sleeps forever");

	reset(reset_due);
	r = radeon_fence_default_wait(&fence.base, true, 100);
	run_rest();
	check("a wait that ends for a due reset keeps the wake-up of the other waiter",
	      r == -EDEADLK && task_b.woken == 1 && balanced(),
	      "the other waiter sleeps forever or a reference remains");

	reset(parked);
	r = radeon_fence_default_wait(&fence.base, true, 100);
	run_rest();
	check("a parked GPU wakes the other waiter with an error",
	      task_b.woken == 1 && fence.base.error == -EIO && balanced(),
	      "the other waiter sleeps forever or a reference remains");

	reset(again);
	r = radeon_fence_default_wait(&fence.base, true, 100);
	signal_is_pending = false;
	if (!setjmp(asleep)) {
		r = radeon_fence_default_wait(&fence.base, true, 100);
		check("a repeated wait on the same fence ends", r > 0 && balanced(),
		      "wrong result or a reference remains");
	} else {
		check("a repeated wait on the same fence ends", false,
		      "the repeated wait sleeps forever");
	}

	reset(alone);
	r = radeon_fence_default_wait(&fence.base, false, 100);
	check("control: a single wait ends and releases its references",
	      r > 0 && balanced(), "wrong result or a reference remains");

	reset(left);
	r = radeon_fence_default_wait(&fence.base, true, 100);
	run_rest();
	check("control: an abandoned fence releases its references",
	      r == -ERESTARTSYS && balanced(), "a reference or queue entry remains");

	reset(both);
	r = radeon_fence_default_wait(&fence.base, false, 100);
	check("control: completion wakes both waiters",
	      r > 0 && task_b.woken == 1 && balanced(), "a waiter was not woken");

	return failures ? 1 : 0;
}
