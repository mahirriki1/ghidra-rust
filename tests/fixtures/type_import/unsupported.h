/* SPDX-License-Identifier: Apache-2.0 */
typedef int NeverPublish;
#if defined(PICK_ONE)
typedef unsigned int Choice;
#else
typedef unsigned long Choice;
#endif
