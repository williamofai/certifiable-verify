# Contributing to certifiable-verify

Thank you for your interest in contributing to certifiable-verify! This project is part of the certifiable-* ecosystem for safety-critical ML systems.

## Before You Contribute

### Contributor License Agreement

Before we can accept your contribution, you must sign the [Contributor License Agreement](CONTRIBUTOR-LICENSE-AGREEMENT.md). This is required for all contributions, no matter how small.

### Code Standards

This is safety-critical software targeting DO-178C, IEC 62304, and ISO 26262 certification. All contributions must meet production standards:

1. **Pure C99** — No compiler extensions
2. **Zero dynamic allocation** — No malloc/free in library code
3. **No floating-point** — Integer-only arithmetic in critical paths
4. **Bounded loops** — All loops must have provable upper bounds
5. **Full traceability** — Every function must reference its SRS requirement

## How to Contribute

### Reporting Issues

1. Check existing issues first
2. Use the issue template
3. Include:
   - Platform and compiler version
   - Minimal reproduction case
   - Expected vs actual behavior

### Submitting Changes

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Make your changes following the code standards
4. Add tests for new functionality
5. Ensure all tests pass: `cd build && ctest --output-on-failure`
6. Ensure no compiler warnings: `make clean && make`
7. Submit a pull request

### Code Style

```c
/**
 * @brief Brief description of function
 * @param param_name Description of parameter
 * @return Description of return value
 * @traceability SRS-XXX-YYY REQ-XXX-ZZZ
 *
 * Longer description if needed.
 */
cv_result_t cv_function_name(const type_t *input,
                              type_t *output,
                              cv_fault_flags_t *faults)
{
    /* Validate inputs */
    if (!input || !output || !faults) {
        return CV_ERR_NULL;
    }
    
    /* Implementation */
    
    return CV_OK;
}
```

### Commit Messages

```
module: Brief description (50 chars max)

Longer description if needed. Explain what and why,
not how (the code shows how).

Traceability: SRS-XXX-YYY REQ-XXX-ZZZ
```

### Testing

- Every new function needs tests
- Tests must be deterministic (no random values without seeds)
- Use the existing test framework macros:

```c
static int test_your_function(void)
{
    /* Setup */
    cv_fault_flags_t faults = {0};
    
    /* Execute */
    cv_result_t rc = cv_your_function(..., &faults);
    
    /* Verify */
    ASSERT(rc == CV_OK);
    ASSERT(!cv_has_fault(&faults));
    
    return 1;
}
```

## Areas for Contribution

### High Priority

- Cross-platform testing (ARM, RISC-V)
- Additional test vectors
- Documentation improvements
- Performance optimizations (that maintain determinism)

### Future Work

- Full replay integration with certifiable-training
- Full replay integration with certifiable-quant
- Full replay integration with certifiable-deploy
- Full replay integration with certifiable-inference
- Full replay integration with certifiable-monitor

## Questions?

- Open a GitHub issue for technical questions
- Email william@fstopify.com for licensing questions

## Code of Conduct

Be professional. Be respectful. Focus on the technical merits.

---

Copyright © 2026 The Murray Family Innovation Trust. All rights reserved.
