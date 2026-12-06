// Copyright (c) 2015-2021 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package policy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/minio/minio-go/v7/pkg/set"
)

// ResourceSet - set of resources in policy statement.
type ResourceSet map[Resource]struct{}

// BucketResourceExists - checks if at least one bucket resource exists in the set.
func (resourceSet ResourceSet) BucketResourceExists() bool {
	for resource := range resourceSet {
		if resource.isBucketPattern() {
			return true
		}
	}

	return false
}

// ObjectResourceExists - checks if at least one object resource exists in the set.
func (resourceSet ResourceSet) ObjectResourceExists() bool {
	for resource := range resourceSet {
		if resource.isObjectPattern() {
			return true
		}
	}

	return false
}

// Add - adds resource to resource set.
func (resourceSet ResourceSet) Add(resource Resource) {
	resourceSet[resource] = struct{}{}
}

// Equals - checks whether given resource set is equal to current resource set or not.
func (resourceSet ResourceSet) Equals(sresourceSet ResourceSet) bool {
	// If length of set is not equal to length of given set, the
	// set is not equal to given set.
	if len(resourceSet) != len(sresourceSet) {
		return false
	}

	// As both sets are equal in length, check each elements are equal.
	for k := range resourceSet {
		if _, ok := sresourceSet[k]; !ok {
			return false
		}
	}

	return true
}

// Intersection - returns resources available in both ResourceSet.
func (resourceSet ResourceSet) Intersection(sset ResourceSet) ResourceSet {
	nset := NewResourceSet()
	for k := range resourceSet {
		if _, ok := sset[k]; ok {
			nset.Add(k)
		}
	}

	return nset
}

// MarshalJSON - encodes ResourceSet to JSON data.
func (resourceSet ResourceSet) MarshalJSON() ([]byte, error) {
	resources := []Resource{}
	for resource := range resourceSet {
		resources = append(resources, resource)
	}

	return json.Marshal(resources)
}

// MatchResource matches object name with resource patterns only.
func (resourceSet ResourceSet) MatchResource(resource string) bool {
	for r := range resourceSet {
		if r.MatchResource(resource) {
			return true
		}
	}
	return false
}

// Match - matches object name with anyone of resource pattern in resource set.
func (resourceSet ResourceSet) Match(resource string, conditionValues map[string][]string) bool {
	for r := range resourceSet {
		if r.Match(resource, conditionValues) {
			return true
		}
	}

	return false
}

// KMS names identify keys verbatim. Older admin policies may contain resources
// that fail KMS validation on policy writes. Those entries cannot grant access
// or exempt a key from an explicit denial, while valid S3 bucket resources on
// mixed admin statements (such as admin:*) simply do not match KMS keys.
func (resourceSet ResourceSet) matchesKMSKey(key string, values map[string][]string, invalidMatches, allowS3 bool) bool {
	for r := range resourceSet {
		if r.IsBareARN() || !r.IsValid() {
			if invalidMatches {
				return true
			}
			continue
		}
		if !r.isKMS() {
			if allowS3 && (r.isS3() || r.isTable()) {
				continue
			}
			if invalidMatches {
				return true
			}
			continue
		}
		if r.match(key, key, values) {
			return true
		}
	}
	return false
}

func (resourceSet ResourceSet) matchesAnyKMSKey(invalidMatches, allowS3 bool) bool {
	for r := range resourceSet {
		if r.IsBareARN() || !r.IsValid() {
			if invalidMatches {
				return true
			}
			continue
		}
		if !r.isKMS() {
			if allowS3 && (r.isS3() || r.isTable()) {
				continue
			}
			if invalidMatches {
				return true
			}
			continue
		}
		return true
	}
	return false
}

func (resourceSet ResourceSet) matchesAllKMSKeys(values map[string][]string, invalidMatches, allowS3 bool) bool {
	// Wildcard-only patterns cover either an exact byte length (one per '?')
	// or every length from that point on (when '*' is present). KMS key
	// names are nonempty. Different entries may cover the lengths together.
	var exactLengths map[int]bool
	var unboundedFrom int
	for r := range resourceSet {
		if r.IsBareARN() || !r.IsValid() {
			if invalidMatches {
				return true
			}
			continue
		}
		if !r.isKMS() {
			if allowS3 && (r.isS3() || r.isTable()) {
				continue
			}
			if invalidMatches {
				return true
			}
			continue
		}
		pattern := r.expandedPattern(values)
		if strings.Trim(pattern, "*?") != "" {
			continue
		}
		length := strings.Count(pattern, "?")
		if length < len(pattern) {
			if length <= 1 {
				return true
			}
			if unboundedFrom == 0 || length < unboundedFrom {
				unboundedFrom = length
			}
		} else {
			if exactLengths == nil {
				exactLengths = make(map[int]bool)
			}
			exactLengths[length] = true
		}
	}
	for length := 1; length < unboundedFrom; length++ {
		if !exactLengths[length] {
			return false
		}
	}
	return unboundedFrom != 0
}

func (resourceSet ResourceSet) namesKMSNamespace() bool {
	for r := range resourceSet {
		if r.namesKMSNamespace() {
			return true
		}
	}
	return false
}

func (resourceSet ResourceSet) namesTableNamespace() bool {
	for r := range resourceSet {
		if r.Type == ResourceARNS3Tables {
			return true
		}
	}
	return false
}

func (resourceSet ResourceSet) matchS3(resource string, conditionValues map[string][]string, invalidMatches, allowKMS bool) bool {
	for r := range resourceSet {
		if r.namesKMSNamespace() {
			if allowKMS && r.Type == ResourceARNKMS && r.IsValid() {
				continue
			}
			if invalidMatches {
				return true
			}
			continue
		}
		if r.Match(resource, conditionValues) {
			return true
		}
	}
	return false
}

func (resourceSet ResourceSet) String() string {
	resources := []string{}
	for resource := range resourceSet {
		resources = append(resources, resource.String())
	}
	sort.Strings(resources)

	return fmt.Sprintf("%v", resources)
}

// UnmarshalJSON - decodes JSON data to ResourceSet.
func (resourceSet *ResourceSet) UnmarshalJSON(data []byte) error {
	var sset set.StringSet
	if err := json.Unmarshal(data, &sset); err != nil {
		return err
	}

	*resourceSet = make(ResourceSet)
	for _, s := range sset.ToSlice() {
		resource, err := ParseResource(s)
		if err != nil {
			return err
		}

		if _, found := (*resourceSet)[resource]; found {
			return Errorf("duplicate resource '%v' found", s)
		}

		resourceSet.Add(resource)
	}

	return nil
}

func (resourceSet ResourceSet) hasAmbiguousWildcard() bool {
	for r := range resourceSet {
		if r.ambiguousWildcard() {
			return true
		}
	}
	return false
}

// ValidateStrict rejects resources tolerated only when loading existing
// policies.
func (resourceSet ResourceSet) ValidateStrict() error {
	for resource := range resourceSet {
		if resource.ambiguousWildcard() || (resource.Type == ResourceARNAll && resource.Pattern != "*" && !resource.IsBareARN()) {
			return Errorf("invalid resource %q: specify an ARN or the global wildcard", resource.String())
		}
		if resource.IsBareARN() {
			return Errorf("invalid resource '%v' - an ARN prefix with no resource after it does not name a resource; specify a resource, or use '%v*' to mean every resource under that prefix",
				resource.Pattern, resource.Pattern)
		}
	}

	return nil
}

// ValidateS3 - validates ResourceSet is S3.
func (resourceSet ResourceSet) ValidateS3() error {
	for resource := range resourceSet {
		if !resource.isS3() {
			return Errorf("resource '%v' type is not S3", resource)
		}
		if err := resource.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ValidateKMS - validates ResourceSet is KMS.
func (resourceSet ResourceSet) ValidateKMS() error {
	for resource := range resourceSet {
		if !resource.isKMS() {
			return Errorf("resource '%v' type is not KMS", resource)
		}
		if err := resource.Validate(); err != nil {
			return err
		}
	}

	return nil
}

func (resourceSet ResourceSet) validateAdminMixed() error {
	for resource := range resourceSet {
		if !resource.isS3() && !resource.isKMS() {
			return Errorf("resource '%v' type is not S3 or KMS", resource)
		}
		if err := resource.Validate(); err != nil {
			return err
		}
	}

	return nil
}

func (resourceSet ResourceSet) validateNotActionScope() error {
	for resource := range resourceSet {
		if !resource.isS3() && !resource.isKMS() && !resource.isTable() {
			return Errorf("resource '%v' type is not S3, S3 Tables, or KMS", resource)
		}
		if err := resource.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ValidateTable - validates ResourceSet is S3 Tables.
func (resourceSet ResourceSet) ValidateTable() error {
	for resource := range resourceSet {
		if !resource.isTable() {
			return Errorf("resource '%v' type is not S3 Tables", resource)
		}
		if err := resource.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ValidateVectors - validates ResourceSet for S3 Vectors.
// S3 Vectors uses S3 ARN format for resources (e.g., arn:aws:s3:::vectors-bucket/*).
func (resourceSet ResourceSet) ValidateVectors() error {
	for resource := range resourceSet {
		if !resource.isS3() {
			return Errorf("resource '%v' type is not S3", resource)
		}
		if err := resource.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ValidateBucket - validates ResourceSet is for given bucket or not.
func (resourceSet ResourceSet) ValidateBucket(bucketName string) error {
	for resource := range resourceSet {
		if err := resource.ValidateBucket(bucketName); err != nil {
			return err
		}
	}

	return nil
}

// ToSlice - returns slice of resources from the resource set.
func (resourceSet ResourceSet) ToSlice() []Resource {
	resources := []Resource{}
	for resource := range resourceSet {
		resources = append(resources, resource)
	}

	return resources
}

// Clone clones ResourceSet structure
func (resourceSet ResourceSet) Clone() ResourceSet {
	return NewResourceSet(resourceSet.ToSlice()...)
}

// NewResourceSet - creates new resource set.
func NewResourceSet(resources ...Resource) ResourceSet {
	resourceSet := make(ResourceSet)
	for _, resource := range resources {
		resourceSet.Add(resource)
	}

	return resourceSet
}

// NewResourceStrings - creates new resource set from strings
func NewResourceStrings(resources ...string) ResourceSet {
	resourceSet := make(ResourceSet)
	for _, resource := range resources {
		resourceSet.Add(NewResource(resource))
	}

	return resourceSet
}
