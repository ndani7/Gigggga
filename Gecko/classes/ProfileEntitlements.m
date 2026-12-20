#import "ProfileEntitlements.h"
#import <mach-o/fat.h>
#import <mach-o/loader.h>
#import <libkern/OSByteOrder.h>
#import <string.h>
#import <errno.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

static BOOL range_ok(NSUInteger offset, NSUInteger length, NSUInteger total) {
    return offset <= total && length <= total - offset;
}

static uint32_t read_be32(const uint8_t *p) {
    uint32_t value = 0;
    memcpy(&value, p, sizeof(value));
    return OSSwapBigToHostInt32(value);
}

static uint64_t read_be64(const uint8_t *p) {
    uint64_t value = 0;
    memcpy(&value, p, sizeof(value));
    return OSSwapBigToHostInt64(value);
}

static uint32_t read_le32(const uint8_t *p) {
    uint32_t value = 0;
    memcpy(&value, p, sizeof(value));
    return OSSwapLittleToHostInt32(value);
}

static NSDictionary *parse_xml_entitlements_blob(const uint8_t *blob, NSUInteger available) {
    const uint32_t XMLMagic = 0xfade7171;
    if (available < 8 || read_be32(blob) != XMLMagic) return nil;
    uint32_t blobLength = read_be32(blob + 4);
    if (blobLength < 8 || blobLength > available) return nil;
    NSUInteger payloadLength = blobLength - 8;
    while (payloadLength > 0 && blob[8 + payloadLength - 1] == 0) payloadLength--;
    NSData *plistData = [NSData dataWithBytes:blob + 8 length:payloadLength];
    id object = [NSPropertyListSerialization propertyListWithData:plistData
                                                           options:NSPropertyListImmutable
                                                            format:nil
                                                             error:nil];
    return [object isKindOfClass:NSDictionary.class] ? object : nil;
}

static BOOL thin_slice(NSData *file, NSUInteger *sliceOffset, NSUInteger *sliceLength) {
    const uint8_t *bytes = file.bytes;
    NSUInteger length = file.length;
    if (length < 4) return NO;

    uint32_t magicBE = read_be32(bytes);
    if (magicBE != FAT_MAGIC && magicBE != FAT_MAGIC_64) {
        *sliceOffset = 0;
        *sliceLength = length;
        return YES;
    }

    if (length < sizeof(struct fat_header)) return NO;
    uint32_t count = read_be32(bytes + 4);
    BOOL is64 = magicBE == FAT_MAGIC_64;
    NSUInteger entrySize = is64 ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
    NSUInteger tableSize = 0;
    if (__builtin_mul_overflow((NSUInteger)count, entrySize, &tableSize) ||
        !range_ok(sizeof(struct fat_header), tableSize, length)) return NO;

    NSUInteger fallbackOffset = 0, fallbackLength = 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *entry = bytes + sizeof(struct fat_header) + (NSUInteger)i * entrySize;
        cpu_type_t cpu = (cpu_type_t)read_be32(entry);
        uint64_t offset = is64 ? read_be64(entry + 8) : read_be32(entry + 8);
        uint64_t size = is64 ? read_be64(entry + 16) : read_be32(entry + 12);
        if (offset > NSUIntegerMax || size > NSUIntegerMax ||
            !range_ok((NSUInteger)offset, (NSUInteger)size, length)) continue;
        if (fallbackLength == 0) {
            fallbackOffset = (NSUInteger)offset;
            fallbackLength = (NSUInteger)size;
        }
        if (cpu == CPU_TYPE_ARM64) {
            *sliceOffset = (NSUInteger)offset;
            *sliceLength = (NSUInteger)size;
            return YES;
        }
    }
    if (fallbackLength == 0) return NO;
    *sliceOffset = fallbackOffset;
    *sliceLength = fallbackLength;
    return YES;
}

NSDictionary *gecko_entitlements_for_executable(NSString *path) {
    NSData *file = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!file) return nil;

    NSUInteger sliceOffset = 0, sliceLength = 0;
    if (!thin_slice(file, &sliceOffset, &sliceLength) || sliceLength < sizeof(struct mach_header)) return nil;
    const uint8_t *bytes = (const uint8_t *)file.bytes + sliceOffset;

    uint32_t magic = read_le32(bytes);
    BOOL is64 = magic == MH_MAGIC_64;
    if (!is64 && magic != MH_MAGIC) return nil;
    NSUInteger headerSize = is64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header);
    if (sliceLength < headerSize) return nil;
    uint32_t commandCount = read_le32(bytes + 16);
    uint32_t commandBytes = read_le32(bytes + 20);
    if (!range_ok(headerSize, commandBytes, sliceLength)) return nil;

    uint32_t signatureOffset = 0, signatureSize = 0;
    NSUInteger cursor = headerSize;
    for (uint32_t i = 0; i < commandCount; i++) {
        if (!range_ok(cursor, sizeof(struct load_command), sliceLength)) return nil;
        uint32_t command = read_le32(bytes + cursor);
        uint32_t size = read_le32(bytes + cursor + 4);
        if (size < sizeof(struct load_command) || !range_ok(cursor, size, sliceLength)) return nil;
        if (command == LC_CODE_SIGNATURE && size >= sizeof(struct linkedit_data_command)) {
            signatureOffset = read_le32(bytes + cursor + 8);
            signatureSize = read_le32(bytes + cursor + 12);
            break;
        }
        cursor += size;
    }
    if (signatureSize < 12 || !range_ok(signatureOffset, signatureSize, sliceLength)) return nil;

    const uint8_t *signature = bytes + signatureOffset;
    const uint32_t embeddedSignatureMagic = 0xfade0cc0;
    const uint32_t XMLSlot = 5;
    if (read_be32(signature) != embeddedSignatureMagic) return nil;
    uint32_t superLength = read_be32(signature + 4);
    uint32_t blobCount = read_be32(signature + 8);
    if (superLength > signatureSize || superLength < 12 ||
        !range_ok(12, (NSUInteger)blobCount * 8, superLength)) return nil;

    for (uint32_t i = 0; i < blobCount; i++) {
        const uint8_t *index = signature + 12 + (NSUInteger)i * 8;
        uint32_t type = read_be32(index);
        uint32_t offset = read_be32(index + 4);
        if (type != XMLSlot || !range_ok(offset, 8, superLength)) continue;
        const uint8_t *blob = signature + offset;
        uint32_t blobLength = read_be32(blob + 4);
        if (blobLength < 8 || !range_ok(offset, blobLength, superLength)) continue;
        NSDictionary *entitlements = parse_xml_entitlements_blob(blob, blobLength);
        if (entitlements) return entitlements;
    }
    return nil;
}

NSDictionary *gecko_entitlements_for_pid(pid_t pid) {
    // CS_OPS_ENTITLEMENTS_BLOB. Entitlement plists are normally a few KB;
    // retry with the length returned in the blob header if 64 KB is too small.
    const unsigned int operation = 7;
    NSUInteger capacity = 64 * 1024;
    for (int attempt = 0; attempt < 2; attempt++) {
        NSMutableData *buffer = [NSMutableData dataWithLength:capacity];
        int rc = csops(pid, operation, buffer.mutableBytes, buffer.length);
        if (rc == 0) return parse_xml_entitlements_blob(buffer.bytes, buffer.length);
        if (errno != ERANGE || buffer.length < 8) return nil;
        uint32_t required = read_be32((const uint8_t *)buffer.bytes + 4);
        if (required <= capacity || required > 1024 * 1024) return nil;
        capacity = required;
    }
    return nil;
}

NSArray<NSDictionary<NSString *, NSString *> *> *gecko_installed_user_apps(void) {
    // LSApplicationWorkspace has no usable public header; reach it through
    // the runtime so the build needs no private decgeckotions.
    Class workspaceClass = NSClassFromString(@"LSApplicationWorkspace");
    if (!workspaceClass) return @[];
    id workspace = [workspaceClass performSelector:@selector(defaultWorkspace)];
    if (!workspace) return @[];
    NSArray *applications = [workspace performSelector:@selector(allApplications)];
    if (![applications isKindOfClass:[NSArray class]]) return @[];

    NSString *selfBundleID = [[NSBundle mainBundle] bundleIdentifier];
    NSMutableDictionary<NSString *, NSDictionary<NSString *, NSString *> *> *byBundleID = [NSMutableDictionary dictionary];
    for (id application in applications) {
        if (![application respondsToSelector:@selector(bundleIdentifier)]) continue;
        NSString *bundleID = [application performSelector:@selector(bundleIdentifier)];
        if (![bundleID isKindOfClass:[NSString class]] || bundleID.length == 0) continue;
        // User-installed only: system applications report a different
        // application type, and anything Apple-signed is excluded outright
        // because App Store updates of stock apps can report as User.
        if ([application respondsToSelector:@selector(applicationType)]) {
            NSString *type = [application performSelector:@selector(applicationType)];
            if ([type isKindOfClass:[NSString class]] &&
                [type caseInsensitiveCompare:@"User"] != NSOrderedSame) {
                continue;
            }
        }
        if ([bundleID hasPrefix:@"com.apple."]) continue;
        // Never offer the running process itself, whatever bundle id the
        // current re-sign carries.
        if (selfBundleID.length > 0 && [bundleID caseInsensitiveCompare:selfBundleID] == NSOrderedSame) continue;

        NSString *name = nil;
        if ([application respondsToSelector:@selector(localizedName)]) {
            name = [application performSelector:@selector(localizedName)];
        }
        if (![name isKindOfClass:[NSString class]] || name.length == 0) name = bundleID;
        byBundleID[bundleID] = @{ @"bundleIdentifier": bundleID, @"name": name };
    }
    return [byBundleID.allValues sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] compare:b[@"name"] options:NSCaseInsensitiveSearch];
    }];
}
