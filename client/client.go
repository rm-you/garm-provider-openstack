// Copyright 2023 Cloudbase Solutions SRL
//
//    Licensed under the Apache License, Version 2.0 (the "License"); you may
//    not use this file except in compliance with the License. You may obtain
//    a copy of the License at
//
//         http://www.apache.org/licenses/LICENSE-2.0
//
//    Unless required by applicable law or agreed to in writing, software
//    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
//    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
//    License for the specific language governing permissions and limitations
//    under the License.

package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/auth"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/blockstorage/v3/volumes"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	gophercloudconfig "github.com/gophercloud/gophercloud/v2/openstack/config"
	"github.com/gophercloud/gophercloud/v2/openstack/config/clouds"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/pagination"

	"github.com/cloudbase/garm-provider-openstack/config"
	"github.com/cloudbase/garm-provider-openstack/internal/keyringcache"
)

const (
	controllerIDTagName    = "garm-controller-id"
	poolIDTagName          = "garm-pool-id"
	bootVolumeRequestIDKey = "garm-create-id"
	volumeCreating         = "creating"

	// Failed creates have a shorter detached cleanup budget than normal deletion.
	serverCleanupTimeout = 5 * time.Minute
	// How long to look for a boot volume after a create whose outcome is
	// unknown. Deleting the runner removes one that appears later.
	bootVolumeLookupTimeout = time.Minute
)

func NewClient(ctx context.Context, cfg *config.Config, controllerID string) (*OpenstackClient, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is nil")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("failed to validate credentials: %w", err)
	}

	parseOpts, err := cloudParseOptions(cfg)
	if err != nil {
		return nil, err
	}
	cloud, endpointOpts, tlsConfig, err := clouds.Parse(parseOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to load cloud configuration: %w", err)
	}
	// The generic password and token types discover the identity API version
	// while the auth options are built, so they need the cloud's TLS settings
	// before the provider client exists.
	authOpts := []auth.CloudOption{auth.WithTLSConfig(tlsConfig)}
	if cfg.EnableAuthTokenCache {
		authOpts = append(authOpts, auth.WithTokenCache(keyringcache.New()))
		if cfg.AuthTokenCacheNamespace != "" {
			authOpts = append(authOpts, auth.WithTokenCacheNamespace(cfg.AuthTokenCacheNamespace))
		}
	}
	authOptions, err := compatibleCloud(cloud).ToAuthOptions(authOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to load authentication options: %w", err)
	}
	provider, err := gophercloudconfig.NewProviderClient(ctx, authOptions, gophercloudconfig.WithTLSConfig(tlsConfig))
	if err != nil {
		return nil, fmt.Errorf("failed to authenticate: %w", err)
	}

	compute, err := openstack.NewComputeV2(ctx, provider, endpointOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to get compute client: %w", err)
	}
	// Enables filter by tags, metadata property in VM list and boot from volume.
	compute.Microversion = "2.67"

	glance, err := openstack.NewImageV2(ctx, provider, endpointOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to get glance client: %w", err)
	}

	neutron, err := openstack.NewNetworkV2(ctx, provider, endpointOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to get neutron client: %w", err)
	}

	volumeVersion := cloud.VolumeAPIVersion
	if volumeVersion == "" {
		volumeVersion = "3"
	}
	var cinder *gophercloud.ServiceClient
	switch volumeVersion {
	case "v1", "1":
		cinder, err = openstack.NewBlockStorageV1(ctx, provider, endpointOpts)
	case "v2", "2":
		cinder, err = openstack.NewBlockStorageV2(ctx, provider, endpointOpts)
	case "v3", "3":
		cinder, err = openstack.NewBlockStorageV3(ctx, provider, endpointOpts)
	default:
		return nil, fmt.Errorf("invalid volume API version %q", volumeVersion)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get cinder client: %w", err)
	}
	for _, service := range []*gophercloud.ServiceClient{compute, glance, neutron, cinder} {
		configureRateLimitRetries(service.ProviderClient)
	}
	return &OpenstackClient{
		compute:      compute,
		image:        glance,
		network:      neutron,
		volume:       cinder,
		controllerID: controllerID,
	}, nil
}

type ServerWithExt struct {
	servers.Server
}

type OpenstackClient struct {
	compute *gophercloud.ServiceClient
	image   *gophercloud.ServiceClient
	network *gophercloud.ServiceClient
	volume  *gophercloud.ServiceClient

	controllerID string
}

// CreateServerFromImage creates a new server from an image.
func (o *OpenstackClient) CreateServerFromImage(ctx context.Context, createOpts servers.CreateOpts) (srv ServerWithExt, err error) {
	defer func() {
		if err != nil {
			nameOrID := createOpts.Name
			if srv.ID != "" {
				nameOrID = srv.ID
			}
			if cleanupErr := o.cleanupServer(ctx, nameOrID); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("failed to clean up server: %w", cleanupErr))
			}
		}
	}()

	if err = servers.Create(ctx, o.compute, createOpts, nil).ExtractInto(&srv); err != nil {
		return srv, fmt.Errorf("failed to create server: %w", err)
	}

	if err := o.waitForStatus(ctx, srv.ID, "ACTIVE", 600); err != nil {
		return srv, fmt.Errorf("server did not reach ACTIVE state after 600 seconds: %w", err)
	}

	return o.GetServer(ctx, srv.ID)
}

// CreateServerFromVolume creates a new server from a volume.
func (o *OpenstackClient) CreateServerFromVolume(ctx context.Context, createOpts servers.CreateOpts, name string) (srv ServerWithExt, err error) {
	defer func() {
		if err != nil {
			nameOrID := name
			if srv.ID != "" {
				nameOrID = srv.ID
			}
			if cleanupErr := o.cleanupServer(ctx, nameOrID); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("failed to clean up server: %w", cleanupErr))
			}
		}
	}()

	if err = servers.Create(ctx, o.compute, createOpts, nil).ExtractInto(&srv); err != nil {
		return srv, fmt.Errorf("failed to create server: %w", err)
	}

	if err := o.waitForStatus(ctx, srv.ID, "ACTIVE", 600); err != nil {
		return srv, fmt.Errorf("server did not reach ACTIVE state after 600 seconds: %w", err)
	}

	return o.GetServer(ctx, srv.ID)
}

func (o *OpenstackClient) cleanupServer(ctx context.Context, nameOrID string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), serverCleanupTimeout)
	defer cancel()
	return o.DeleteServer(cleanupCtx, nameOrID, true)
}

// GetServer returns the server matching a name or ID.
func (o *OpenstackClient) GetServer(ctx context.Context, nameOrId string) (ServerWithExt, error) {
	results, err := o.ListServersWithNameOrID(ctx, nameOrId)
	if err != nil {
		return ServerWithExt{}, fmt.Errorf("failed to find server: %w", err)
	}

	if len(results) == 0 {
		return ServerWithExt{}, fmt.Errorf("failed to find server with name or id %s", nameOrId)
	}

	if len(results) > 1 {
		return ServerWithExt{}, fmt.Errorf("multiple servers with name or id %s; manual intervention required", nameOrId)
	}

	return results[0], nil
}

func (o *OpenstackClient) ListServersWithTags(ctx context.Context, tags []string) ([]ServerWithExt, error) {
	var srvResults []ServerWithExt
	opts := servers.ListOpts{
		Tags: strings.Join(tags, ","),
	}
	pages, err := servers.List(o.compute, opts).AllPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list servers: %w", err)
	}

	err = servers.ExtractServersInto(pages, &srvResults)
	if err != nil {
		return nil, fmt.Errorf("failed to extract server info: %w", err)
	}

	return srvResults, nil
}

// ListServersWithNameOrID will return an array of servers that match a name or ID. When passing
// in an ID, there is no chance that this function will return an array larger than one element.
// When passing in a name, the function may return an array larger than 1 element.
func (o *OpenstackClient) ListServersWithNameOrID(ctx context.Context, nameOrId string) ([]ServerWithExt, error) {
	if isUUID(nameOrId) {
		var srv ServerWithExt
		if err := servers.Get(ctx, o.compute, nameOrId).ExtractInto(&srv); err != nil {
			return nil, fmt.Errorf("failed to get server: %w", err)
		}
		var controllerIDValue string
		if srv.Tags != nil {
			for _, tag := range *srv.Tags {
				if strings.HasPrefix(tag, controllerIDTagName+"=") {
					parts := strings.SplitN(tag, "=", 2)
					controllerIDValue = parts[1]
					break
				}
			}
		}
		if controllerIDValue != o.controllerID {
			return nil, fmt.Errorf("server with name or ID %s not found", nameOrId)
		}
		return []ServerWithExt{srv}, nil
	}

	tags := []string{
		controllerIDTagName + "=" + o.controllerID,
	}

	srvResults, err := o.ListServersWithTags(ctx, tags)
	if err != nil {
		return nil, fmt.Errorf("failed to find server by name: %w", err)
	}

	results := []ServerWithExt{}
	for _, result := range srvResults {
		if result.Name == nameOrId {
			results = append(results, result)
		}
	}

	return results, nil
}

// ListServers returns servers belonging to a pool.
func (o *OpenstackClient) ListServers(ctx context.Context, poolID string) ([]ServerWithExt, error) {
	tags := []string{
		poolIDTagName + "=" + poolID,
		controllerIDTagName + "=" + o.controllerID,
	}

	return o.ListServersWithTags(ctx, tags)
}

func (o *OpenstackClient) waitForStatus(ctx context.Context, id, status string, secs int) error {
	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(secs)*time.Second)
	defer cancel()

	return waitFor(waitCtx, func(ctx context.Context) (bool, error) {
		result := servers.Get(ctx, o.compute, id)

		current, err := result.Extract()
		if err != nil {
			if gophercloud.ResponseCodeIs(err, http.StatusNotFound) && status == "DELETED" {
				return true, nil
			}
			return false, fmt.Errorf("could not find server %s: %w", id, err)
		}

		if current.Status == status {
			return true, nil
		}

		if current.Status == "ERROR" && status != "DELETED" {
			return false, fmt.Errorf("instance in ERROR state")
		}

		return false, nil
	})
}

func (o *OpenstackClient) deleteServerByID(ctx context.Context, id string, waitForDelete bool) error {
	response := servers.ForceDelete(ctx, o.compute, id)
	if response.StatusCode == 404 {
		return nil
	}

	if err := response.ExtractErr(); err != nil {
		return err
	}

	if waitForDelete {
		if err := o.waitForStatus(ctx, id, "DELETED", 600); err != nil {
			return fmt.Errorf("failed to delete server: %w", err)
		}
	}

	return nil
}

// DeleteServer server deletes servers that match nameOrID.
// Warning: If a name is passed in, all servers with the same name, that match the controller ID
// set in the tags, will be deleted
func (o *OpenstackClient) DeleteServer(ctx context.Context, nameOrID string, waitForDelete bool) error {
	results, err := o.ListServersWithNameOrID(ctx, nameOrID)
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return nil
		}
		return fmt.Errorf("failed to find server: %w", err)
	}
	for _, srv := range results {
		if err := o.deleteServerByID(ctx, srv.ID, waitForDelete); err != nil {
			if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				continue
			}
			return fmt.Errorf("failed to delete server with ID %s: %w", srv.ID, err)
		}
	}
	return nil
}

// GetFlavor resolves a flavor name or ID to a flavor.
func (o *OpenstackClient) GetFlavor(ctx context.Context, nameOrId string) (*flavors.Flavor, error) {
	var flavor *flavors.Flavor
	var err error
	flavor, err = flavors.Get(ctx, o.compute, nameOrId).Extract()
	if err == nil {
		return flavor, nil
	}

	if err := flavors.ListDetail(o.compute, nil).EachPage(ctx, func(ctx context.Context, page pagination.Page) (bool, error) {
		flavorResults, err := flavors.ExtractFlavors(page)
		if err != nil {
			return false, fmt.Errorf("failed to extract flavors: %w", err)
		}

		for _, res := range flavorResults {
			if res.ID == nameOrId || res.Name == nameOrId {
				// return the first one we find.
				flavor = &res
				return false, nil
			}
		}
		return true, nil
	}); err != nil {
		return nil, fmt.Errorf("failed to list flavors: %w", err)
	}

	if flavor == nil {
		return nil, fmt.Errorf("failed to find flavor with name or id %s", nameOrId)
	}

	return flavor, nil
}

// GetImage gets details of an image passed in by ID.
func (o *OpenstackClient) GetImage(ctx context.Context, nameOrID, imageVisibility string) (*images.Image, error) {
	var result *images.Image
	var err error

	if isUUID(nameOrID) {
		result, err = images.Get(ctx, o.image, nameOrID).Extract()
		if err != nil {
			return nil, fmt.Errorf("failed to find image: %w", err)
		}
		return result, nil
	}

	// ensure default
	if imageVisibility == "" {
		imageVisibility = "public"
	}

	opts := images.ListOpts{
		Name:       nameOrID,
		Visibility: images.ImageVisibility(imageVisibility),
		Status:     images.ImageStatusActive,
	}
	// perhaps it's a name. List all images and look for the image by name.
	if err := images.List(o.image, opts).EachPage(ctx, func(ctx context.Context, page pagination.Page) (bool, error) {
		imgResults, err := images.ExtractImages(page)
		if err != nil {
			return false, err
		}
		for _, img := range imgResults {
			if img.ID == nameOrID || img.Name == nameOrID {
				// return the first one we find.
				result = &img
				return false, nil
			}
		}
		return true, nil
	}); err != nil {
		return nil, fmt.Errorf("failed to get image with name or id %s: %w", nameOrID, err)
	}

	if result == nil {
		return nil, fmt.Errorf("failed to find image with name or id %s and visibility '%s'", nameOrID, imageVisibility)
	}

	return result, nil
}

// GetNetwork returns network details
func (o *OpenstackClient) GetNetwork(ctx context.Context, nameOrID string) (*networks.Network, error) {
	var net *networks.Network
	var err error

	if isUUID(nameOrID) {
		net, err = networks.Get(ctx, o.network, nameOrID).Extract()
		if err != nil {
			return nil, fmt.Errorf("failed to get network: %w", err)
		}
		return net, nil
	}

	if err := networks.List(o.network, nil).EachPage(ctx, func(ctx context.Context, page pagination.Page) (bool, error) {
		netResults, err := networks.ExtractNetworks(page)
		if err != nil {
			return false, fmt.Errorf("failed to extract networks: %w", err)
		}

		for _, network := range netResults {
			if network.ID == nameOrID || network.Name == nameOrID {
				// return the first one we find.
				net = &network
				return false, nil
			}
		}
		return true, nil
	}); err != nil {
		return nil, fmt.Errorf("failed to list networks: %w", err)
	}

	if net == nil {
		return nil, fmt.Errorf("failed to find network with name or id %s", nameOrID)
	}

	return net, nil
}

func (o *OpenstackClient) StopServer(ctx context.Context, nameOrID string) error {
	srv, err := o.GetServer(ctx, nameOrID)
	if err != nil {
		return fmt.Errorf("failed to get server: %w", err)
	}

	if srv.Status == "SHUTOFF" {
		return nil
	}

	if err := servers.Stop(ctx, o.compute, srv.ID).ExtractErr(); err != nil {
		return fmt.Errorf("failed to stop server: %w", err)
	}

	return nil
}

func (o *OpenstackClient) StartServer(ctx context.Context, nameOrID string) error {
	srv, err := o.GetServer(ctx, nameOrID)
	if err != nil {
		return fmt.Errorf("failed to get server: %w", err)
	}

	if srv.Status == "ACTIVE" {
		return nil
	}

	if err := servers.Start(ctx, o.compute, srv.ID).ExtractErr(); err != nil {
		return fmt.Errorf("failed to start server: %w", err)
	}

	return nil
}

func isUUID(data string) bool {
	if _, err := uuid.Parse(data); err == nil {
		return true
	}

	return false
}

// CreateBootVolume creates and waits for a bootable Cinder volume.
func (o *OpenstackClient) CreateBootVolume(ctx context.Context, name, imageID, volumeType, availabilityZone string, sizeGB int) (*volumes.Volume, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	requestID := uuid.NewString()
	createOpts := volumes.CreateOpts{
		Name:             name,
		Size:             sizeGB,
		ImageID:          imageID,
		VolumeType:       volumeType,
		AvailabilityZone: availabilityZone,
		Metadata: map[string]string{
			controllerIDTagName:    o.controllerID,
			bootVolumeRequestIDKey: requestID,
		},
	}

	vol, err := volumes.Create(ctx, o.volume, createOpts, nil).Extract()
	if err == nil && vol.ID == "" {
		err = fmt.Errorf("volume create response has no ID")
	}
	if err != nil {
		createErr := fmt.Errorf("failed to create boot volume: %w", err)
		var responseErr gophercloud.ErrUnexpectedResponseCode
		if errors.As(err, &responseErr) && responseErr.Actual >= 400 && responseErr.Actual < 500 && responseErr.Actual != http.StatusRequestTimeout {
			return nil, createErr
		}
		// The API may have committed creation before the response was lost.
		// Use the request ID, not just the name, to find this attempt's volumes.
		// A lookup can fail the same way the create just did, so retry it.
		lookupCtx, cancelLookup := context.WithTimeout(context.WithoutCancel(ctx), bootVolumeLookupTimeout)
		defer cancelLookup()
		var found []volumes.Volume
		var listErr error
		recoverErr := waitFor(lookupCtx, func(ctx context.Context) (bool, error) {
			found, listErr = o.listBootVolumes(ctx, name, requestID)
			if listErr != nil && !retryableVolumeError(listErr) {
				return false, listErr
			}
			return listErr == nil && len(found) > 0, nil
		})
		if recoverErr == nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), serverCleanupTimeout)
			defer cancel()
			recoverErr = o.cleanupVolumes(cleanupCtx, found)
		} else if listErr != nil && !errors.Is(recoverErr, listErr) {
			recoverErr = errors.Join(recoverErr, listErr)
		}
		if recoverErr != nil {
			return nil, errors.Join(createErr, fmt.Errorf("recovering boot volume %s (create ID %s): %w", name, requestID, recoverErr))
		}
		return nil, createErr
	}

	if err := o.waitForVolumeStatus(ctx, vol.ID, "available", 300); err != nil {
		waitErr := fmt.Errorf("boot volume %s did not become available: %w", vol.ID, err)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
		defer cancel()
		if cleanupErr := o.CleanupVolume(cleanupCtx, vol.ID); cleanupErr != nil {
			return vol, errors.Join(waitErr, fmt.Errorf("failed to clean up boot volume: %w", cleanupErr))
		}
		return nil, waitErr
	}

	return vol, nil
}

// retryableVolumeError reports whether a Cinder request may have failed only
// for now: anything but a client error other than a timeout or a rate limit.
func retryableVolumeError(err error) bool {
	var responseErr gophercloud.ErrUnexpectedResponseCode
	if !errors.As(err, &responseErr) {
		return true
	}
	switch responseErr.Actual {
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return true
	}
	return responseErr.Actual < 400 || responseErr.Actual >= 500
}

// CleanupVolume waits until Cinder accepts deletion or the volume is gone.
// The caller must bound ctx; attachment transitions may outlive a Nova server.
func (o *OpenstackClient) CleanupVolume(ctx context.Context, volumeID string) error {
	err := waitFor(ctx, func(ctx context.Context) (bool, error) {
		vol, err := volumes.Get(ctx, o.volume, volumeID).Extract()
		if err != nil {
			if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
				return true, nil
			}
			return false, fmt.Errorf("failed to get volume %s for cleanup: %w", volumeID, err)
		}
		if volumeCleanupPending(vol.Status) {
			return false, nil
		}
		err = o.DeleteVolume(ctx, volumeID)
		if gophercloud.ResponseCodeIs(err, http.StatusBadRequest) || gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			// A concurrent attachment may change the state after our GET.
			current, getErr := volumes.Get(ctx, o.volume, volumeID).Extract()
			if gophercloud.ResponseCodeIs(getErr, http.StatusNotFound) {
				return true, nil
			}
			if getErr == nil && volumeCleanupPending(current.Status) {
				return false, nil
			}
			return false, errors.Join(err, getErr)
		}
		return err == nil, err
	})
	if err != nil {
		return fmt.Errorf("failed to clean up volume %s: %w", volumeID, err)
	}
	return nil
}

func volumeCleanupPending(status string) bool {
	switch status {
	case volumeCreating, "downloading", "attaching", "in-use", "detaching", "reserved", "deleting":
		return true
	default:
		return false
	}
}

// DeleteVolume deletes a Cinder volume by ID.
func (o *OpenstackClient) DeleteVolume(ctx context.Context, volumeID string) error {
	err := volumes.Delete(ctx, o.volume, volumeID, nil).ExtractErr()
	if err != nil {
		if gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return nil
		}
		return fmt.Errorf("failed to delete volume %s: %w", volumeID, err)
	}
	return nil
}

func (o *OpenstackClient) waitForVolumeStatus(ctx context.Context, id, status string, secs int) error {
	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(secs)*time.Second)
	defer cancel()

	return waitFor(waitCtx, func(ctx context.Context) (bool, error) {
		vol, err := volumes.Get(ctx, o.volume, id).Extract()
		if err != nil {
			return false, fmt.Errorf("could not find volume %s: %w", id, err)
		}

		if vol.Status == status {
			return true, nil
		}

		if vol.Status == "error" {
			return false, fmt.Errorf("volume %s entered error state", id)
		}

		return false, nil
	})
}

// CleanupBootVolumes removes volumes left by failed creates of the named runner.
func (o *OpenstackClient) CleanupBootVolumes(ctx context.Context, instanceName string) error {
	found, err := o.listBootVolumes(ctx, instanceName+"-root", "")
	if err != nil {
		return err
	}
	return o.cleanupVolumes(ctx, found)
}

func (o *OpenstackClient) listBootVolumes(ctx context.Context, name, requestID string) ([]volumes.Volume, error) {
	if o.controllerID == "" {
		return nil, fmt.Errorf("controller ID is required to identify boot volumes")
	}
	pages, err := volumes.List(o.volume, volumes.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing boot volumes: %w", err)
	}
	listed, err := volumes.ExtractVolumes(pages)
	if err != nil {
		return nil, fmt.Errorf("extracting boot volumes: %w", err)
	}
	var found []volumes.Volume
	for _, vol := range listed {
		if vol.Name != name || vol.Metadata[controllerIDTagName] != o.controllerID || vol.Metadata[bootVolumeRequestIDKey] == "" {
			continue
		}
		if requestID == "" || vol.Metadata[bootVolumeRequestIDKey] == requestID {
			found = append(found, vol)
		}
	}
	return found, nil
}

func (o *OpenstackClient) cleanupVolumes(ctx context.Context, found []volumes.Volume) error {
	var errs []error
	for _, vol := range found {
		if err := o.CleanupVolume(ctx, vol.ID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
